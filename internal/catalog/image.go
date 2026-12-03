package catalog

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	stfile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/stereoscope/pkg/image/docker"
	"github.com/anchore/stereoscope/pkg/image/oci"
	"github.com/anchore/stereoscope/pkg/image/podman"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/javascript"
	"github.com/anchore/syft/syft/pkg/cataloger/python"
	"github.com/anchore/syft/syft/pkg/cataloger/rust"

	"github.com/ossprey/ossprey-cli/internal/trust"
	"github.com/ossprey/ossprey-cli/internal/warn"
)

// Image sources --image-source accepts, named after syft's schemes.
const (
	ImageSourceRegistry = "registry"
	ImageSourceDocker   = "docker"
	ImageSourcePodman   = "podman"
	ImageSourceArchive  = "archive"
	ImageSourceOCIDir   = "oci-dir"
)

// ImageSources lists every value ImageOptions.Source accepts besides "" (auto).
var ImageSources = []string{ImageSourceRegistry, ImageSourceDocker, ImageSourcePodman, ImageSourceArchive, ImageSourceOCIDir}

// ImageOptions tunes a CatalogImage run.
type ImageOptions struct {
	// Source picks where the image is read from, one of ImageSources. Empty
	// detects it: a path on disk is an archive or OCI layout, anything else is
	// looked up in the Docker daemon, then Podman, then pulled from its registry.
	Source string
	// Platform selects one image of a multi-arch manifest ("linux/arm64").
	// Empty is linux on the host's architecture for a registry, and the
	// daemon's own choice for Docker or Podman.
	Platform string
	// Trust names the sources whose packages are marked Trusted.
	Trust trust.Policy
}

// ImageInfo describes the image a CatalogImage run read.
type ImageInfo struct {
	// Source is the provider that supplied it ("docker-archive", "registry", ...).
	Source string
	// ManifestDigest and ID identify exactly which image was read.
	ManifestDigest string
	ID             string
}

// ErrImageSource is returned for an ImageOptions.Source not in ImageSources.
var ErrImageSource = errors.New("unknown image source")

// ErrImagePlatform is returned when a platform is asked of an archive or an
// OCI layout, whose readers cannot select one.
var ErrImagePlatform = errors.New("a platform can be selected only for a registry or daemon image")

// CatalogImage returns the Python, JavaScript and Rust packages in a container
// image's squashed filesystem.
//
// It runs syft's installed-package catalogers (Python dist-info/egg-info,
// node_modules package.json, cargo-auditable binaries) and its lockfile
// catalogers, never the resolvers Catalog shells out to: an image is a built
// artefact, so what it holds is installed, and nothing in it is run. Nor is a
// versionless package resolved to its latest release: everything installed
// has a version, so one without is not an install.
func CatalogImage(ctx context.Context, ref string, opts ImageOptions) ([]Package, ImageInfo, error) {
	img, info, cleanup, err := getImage(ctx, ref, opts)
	if err != nil {
		return nil, ImageInfo{}, err
	}
	defer cleanup()

	squash, err := newImageSquashResolver(ctx, img)
	if err != nil {
		return nil, info, fmt.Errorf("image resolver: %w", err)
	}
	// An image is as untrusted as a checkout: a crafted lockfile in it would
	// reach syft's unbounded TOML parsers just the same.
	var resolver file.Resolver = squash
	resolver = withBoundedLocks(ctx, resolver, "")

	pyCfg := python.DefaultCatalogerConfig()
	jsCfg := javascript.DefaultCatalogerConfig()
	catalogers := []imageCataloger{
		{python.NewInstalledPackageCataloger(), false},
		{javascript.NewPackageCataloger(), false},
		{rust.NewAuditBinaryCataloger(), false},
		{python.NewPackageCataloger(pyCfg), true},
		{javascript.NewLockCataloger(jsCfg), true},
		// npm-shrinkwrap.json and v1 nested dependencies, which syft skips.
		{imageNpmLockCataloger{}, true},
		{rust.NewCargoLockCataloger(), true},
	}

	read := resolverReader(resolver)
	locks := newNpmLockClassifierFrom(read)
	pins := newRequirementPinsFrom(read)
	pyLocals := newPythonLockLocalsFrom(read)
	seen := map[string]int{}
	vetoed := map[int]bool{} // a sighting with no recorded registry: never trusted by registry
	var out []Package
	for _, c := range catalogers {
		pkgs, _, err := c.Catalog(ctx, resolver)
		if err != nil && ctx.Err() == nil {
			warn.Add(ctx, parseEntry(c.Name(), err))
		}
		for _, p := range pkgs {
			t := ossbomType(p.Type)
			if t == "" || !keepImagePackage(ctx, p, c.declared) {
				continue
			}
			// The root project or a workspace member, read back from its lockfile.
			if c.declared && (isUnpublishedNpmLockEntry(p, locks) || pyLocals.isLocal(p)) {
				continue
			}
			// Syft truncates PEP 440 versions it reads out of a requirements file.
			version := p.Version
			if v, ok := pins.versionFor(p); ok {
				version = v
			}
			if t == "cargo" && !validCargoComponent(p.Name, version) {
				warn.Add(ctx, cargoDropEntry("image", cargoDropReason(p.Name), p.Name))
				continue
			}
			marks, why := cargoSourceMarks(p)
			if why != "" {
				warn.Add(ctx, cargoDropEntry("image", why, p.Name))
				continue
			}
			registry := registryOf(p)
			for _, qualifiers := range marks {
				key := dedupKey(t, p.Name, version) + qualifierKey(qualifiers)
				i, ok := seen[key]
				if !ok {
					i = len(out)
					seen[key] = i
					out = append(out, Package{
						Name:       p.Name,
						Version:    version,
						Type:       t,
						Source:     []string{c.Name()},
						Qualifiers: qualifiers,
					})
				}
				out[i].Locations = mergeUnique(out[i].Locations, locations(p))
				out[i].Layers = mergeUnique(out[i].Layers, layers(p))
				// Trust needs every sighting's provenance: an installed copy
				// records none, and a lockfile elsewhere naming the same release
				// on a trusted index says nothing about where that copy came from.
				if registry == "" || vetoed[i] {
					vetoed[i] = true
					out[i].Registries = nil
					continue
				}
				out[i].Registries = mergeUnique(out[i].Registries, []string{registry})
			}
		}
	}

	for i := range out {
		// Cargo can fetch a locked crate from a source a cargo config replaces
		// the lock's registry with, and the image's configs are not read, so no
		// crate is trusted by registry here.
		if out[i].Type == "cargo" {
			out[i].Registries = nil
		}
	}
	markTrustedPackages(out, opts.Trust)
	return out, info, nil
}

// resolverReader reads a file out of the image through r, within maxImageReadBytes.
func resolverReader(r file.Resolver) fileReader {
	return func(realPath string) ([]byte, error) {
		locs, err := r.FilesByPath(realPath)
		if err != nil {
			return nil, err
		}
		if len(locs) == 0 {
			return nil, fmt.Errorf("%s: %w", realPath, fs.ErrNotExist)
		}
		return readLocation(r, locs[0], maxImageReadBytes)
	}
}

// imageCataloger is a syft cataloger plus whether it reads declarations
// (lockfiles) rather than what is installed.
type imageCataloger struct {
	pkg.Cataloger
	declared bool
}

// keepImagePackage drops what an image holds that is not an installed
// third-party package.
func keepImagePackage(ctx context.Context, p pkg.Package, declared bool) bool {
	// A package.json with no name or version marks a module format inside a
	// package ({"type": "commonjs"}), not a package of its own.
	if p.Name == "" || p.Version == "" {
		return false
	}
	locs := locations(p)
	// A lockfile or requirements file inside an installed package is that
	// package's own development tree, not something installed in the image.
	if declared && len(locs) > 0 && !slices.ContainsFunc(locs, func(l string) bool { return !inPackageSink(l) }) {
		return false
	}
	// A package.json or pyproject.toml outside an install tree is the image's
	// own application, which is not published anywhere.
	if !declared && isRootManifestPackage(p) && !slices.ContainsFunc(locs, inPackageSink) {
		return false
	}
	if p.Type == pkg.NpmPkg && isLocalNpmVersion(p.Version) {
		return false
	}
	if isWorkspaceCargoEntry(p) {
		return false
	}
	// cargo-auditable records each crate's source as crates.io, git, local or
	// registry, with no URL to mark a git or registry crate by.
	if m, ok := p.Metadata.(pkg.RustBinaryAuditEntry); ok {
		switch m.Source {
		case "crates.io":
		case "local":
			// The binary's own workspace crates.
			return false
		default:
			warn.Add(ctx, cargoDropEntry("image", "a compiled binary records no URL for its "+sourceName(m.Source)+" source", p.Name))
			return false
		}
	}
	return true
}

// sourceName renders a cargo-auditable source kind for a warning.
func sourceName(s string) string {
	if s == "" {
		return "unnamed"
	}
	return s
}

// inPackageSink reports whether an image path lies inside a directory packages
// are installed into.
func inPackageSink(p string) bool {
	for _, seg := range strings.Split(path.Clean("/"+p), "/") {
		if slices.Contains(packageSinks, seg) {
			return true
		}
	}
	return false
}

// layers returns the image layers a package's files were read from.
func layers(p pkg.Package) []string {
	var out []string
	for _, l := range p.Locations.ToSlice() {
		if l.FileSystemID != "" {
			out = append(out, l.FileSystemID)
		}
	}
	return mergeUnique(nil, out)
}

// getImage reads ref through the providers opts.Source selects, returning the
// first image any of them supplies.
func getImage(ctx context.Context, ref string, opts ImageOptions) (*image.Image, ImageInfo, func(), error) {
	var platform *image.Platform
	if opts.Platform != "" {
		p, err := image.NewPlatform(opts.Platform)
		if err != nil {
			return nil, ImageInfo{}, nil, fmt.Errorf("image platform %q: %w", opts.Platform, err)
		}
		platform = p
	}
	providers, err := imageProviders(ref, opts.Source, platform)
	if err != nil {
		return nil, ImageInfo{}, nil, err
	}
	return firstImage(ctx, ref, providers)
}

// imageProvider builds a stereoscope provider over the temp-dir generator it is given.
type imageProvider func(tmp *stfile.TempDirGenerator) image.Provider

// firstImage returns the image of the first provider that supplies one.
func firstImage(ctx context.Context, ref string, providers []imageProvider) (*image.Image, ImageInfo, func(), error) {
	tmp := stfile.NewTempDirGenerator("ossprey-image")
	var errs []error
	for _, mk := range providers {
		if ctx.Err() != nil {
			break
		}
		// A provider whose image fails to read cleans up the generator it was
		// given, and a shared generator keeps its deleted root, so the next
		// provider could create no directory of its own.
		gen, err := rootedGenerator(tmp)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		p := mk(gen)
		img, abandoned, err := provide(ctx, p, tmp)
		if abandoned {
			return nil, ImageInfo{}, nil, fmt.Errorf("could not read image %q within the scan deadline: %w", ref, err)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Name(), err))
			continue
		}
		info := ImageInfo{Source: p.Name(), ManifestDigest: img.Metadata.ManifestDigest, ID: img.Metadata.ID}
		return img, info, func() {
			_ = img.Cleanup()
			_ = tmp.Cleanup()
		}, nil
	}
	_ = tmp.Cleanup()
	if err := ctx.Err(); err != nil {
		errs = append(errs, err)
	}
	return nil, ImageInfo{}, nil, fmt.Errorf("could not read image %q: %w", ref, errors.Join(errs...))
}

// rootedGenerator returns a child of tmp whose root directory already exists.
// stereoscope's providers only call NewDirectory, which then just reads the
// root, so provide can remove it while a load runs without a data race, and a
// directory the load asks for after that fails instead of outliving the CLI.
func rootedGenerator(tmp *stfile.TempDirGenerator) (*stfile.TempDirGenerator, error) {
	gen := tmp.NewGenerator()
	if _, err := gen.NewDirectory("root"); err != nil {
		return nil, fmt.Errorf("image temp dir: %w", err)
	}
	return gen, nil
}

// provide runs p until it supplies an image or ctx ends. stereoscope reads a
// local archive or layout without looking at ctx, and its layer reading cannot
// be interrupted, so on a deadline provide stops waiting and reports abandoned.
// tmp is removed at once, so a CLI that exits before the load does leaves no
// directory behind (the load then fails its writes), and again when the load
// ends, for what it wrote where a file still open could not be removed.
func provide(ctx context.Context, p image.Provider, tmp *stfile.TempDirGenerator) (*image.Image, bool, error) {
	type result struct {
		img *image.Image
		err error
	}
	done := make(chan result, 1)
	go func() {
		img, err := p.Provide(ctx)
		done <- result{img, err}
	}()
	select {
	case r := <-done:
		return r.img, false, r.err
	case <-ctx.Done():
		_ = tmp.Cleanup()
		go func() {
			r := <-done
			_ = r.img.Cleanup()
			_ = tmp.Cleanup()
		}()
		return nil, true, ctx.Err()
	}
}

// imageProviders returns the stereoscope providers to try for source, in
// order. Built by hand rather than through stereoscope.GetImage, whose
// provider list also links the containerd client and the Singularity reader
// into the binary.
func imageProviders(ref, src string, platform *image.Platform) ([]imageProvider, error) {
	// A zero RegistryOptions authenticates from ~/.docker/config.json and the
	// credential helpers it names (go-containerregistry's default keychain).
	registry := func(tmp *stfile.TempDirGenerator) image.Provider {
		return oci.NewRegistryProvider(tmp, image.RegistryOptions{}, ref, platform)
	}
	dockerDaemon := func(tmp *stfile.TempDirGenerator) image.Provider { return docker.NewDaemonProvider(tmp, ref, platform) }
	podmanDaemon := func(tmp *stfile.TempDirGenerator) image.Provider { return podman.NewDaemonProvider(tmp, ref, platform) }
	ociDir := func(tmp *stfile.TempDirGenerator) image.Provider { return oci.NewDirectoryProvider(tmp, ref) }
	archive := func() []imageProvider {
		return []imageProvider{
			func(tmp *stfile.TempDirGenerator) image.Provider { return docker.NewArchiveProvider(tmp, ref) },
			func(tmp *stfile.TempDirGenerator) image.Provider { return oci.NewArchiveProvider(tmp, ref) },
		}
	}
	// stereoscope's archive and OCI layout readers take no platform: they read
	// the one image a tarball holds, or fail on a multi-platform layout, so a
	// requested platform would be silently ignored rather than honoured.
	local := func(ps []imageProvider) ([]imageProvider, error) {
		if platform != nil {
			return nil, fmt.Errorf("%w: %s is read from disk, which cannot select one", ErrImagePlatform, ref)
		}
		return ps, nil
	}
	switch src {
	case ImageSourceRegistry:
		return []imageProvider{registry}, nil
	case ImageSourceDocker:
		return []imageProvider{dockerDaemon}, nil
	case ImageSourcePodman:
		return []imageProvider{podmanDaemon}, nil
	case ImageSourceArchive:
		return local(archive())
	case ImageSourceOCIDir:
		return local([]imageProvider{ociDir})
	case "":
		if fi, err := os.Stat(ref); err == nil {
			if fi.IsDir() {
				return local([]imageProvider{ociDir})
			}
			return local(archive())
		}
		return []imageProvider{dockerDaemon, podmanDaemon, registry}, nil
	}
	return nil, fmt.Errorf("%w %q (want %s)", ErrImageSource, src, strings.Join(ImageSources, ", "))
}
