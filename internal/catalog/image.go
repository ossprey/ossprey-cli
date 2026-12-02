package catalog

import (
	"context"
	"errors"
	"fmt"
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
	// Empty is the host's platform.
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

	squash, err := newImageSquashResolver(img)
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
		{rust.NewCargoLockCataloger(), true},
	}

	seen := map[string]int{}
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
			if t == "cargo" && !validCargoComponent(p.Name, p.Version) {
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
				key := dedupKey(t, p.Name, p.Version) + qualifierKey(qualifiers)
				if i, ok := seen[key]; ok {
					out[i].Locations = mergeUnique(out[i].Locations, locations(p))
					out[i].Layers = mergeUnique(out[i].Layers, layers(p))
					out[i].Registries = mergeUnique(out[i].Registries, []string{registry})
					continue
				}
				seen[key] = len(out)
				out = append(out, Package{
					Name:       p.Name,
					Version:    p.Version,
					Type:       t,
					Source:     []string{c.Name()},
					Locations:  locations(p),
					Layers:     layers(p),
					Registries: mergeUnique(nil, []string{registry}),
					Qualifiers: qualifiers,
				})
			}
		}
	}

	markTrustedPackages(out, opts.Trust)
	return out, info, nil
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
	tmp := stfile.NewTempDirGenerator("ossprey-image")
	providers, err := imageProviders(tmp, ref, opts.Source, platform)
	if err != nil {
		return nil, ImageInfo{}, nil, err
	}
	var errs []error
	for _, p := range providers {
		img, err := p.Provide(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Name(), err))
			continue
		}
		info := ImageInfo{Source: string(p.Name()), ManifestDigest: img.Metadata.ManifestDigest, ID: img.Metadata.ID}
		return img, info, func() {
			_ = img.Cleanup()
			_ = tmp.Cleanup()
		}, nil
	}
	_ = tmp.Cleanup()
	return nil, ImageInfo{}, nil, fmt.Errorf("could not read image %q: %w", ref, errors.Join(errs...))
}

// imageProviders returns the stereoscope providers to try for source, in
// order. Built by hand rather than through stereoscope.GetImage, whose
// provider list also links the containerd client and the Singularity reader
// into the binary.
func imageProviders(tmp *stfile.TempDirGenerator, ref, src string, platform *image.Platform) ([]image.Provider, error) {
	// A zero RegistryOptions authenticates from ~/.docker/config.json and the
	// credential helpers it names (go-containerregistry's default keychain).
	registry := func() image.Provider { return oci.NewRegistryProvider(tmp, image.RegistryOptions{}, ref, platform) }
	archive := func() []image.Provider {
		return []image.Provider{docker.NewArchiveProvider(tmp, ref), oci.NewArchiveProvider(tmp, ref)}
	}
	switch src {
	case ImageSourceRegistry:
		return []image.Provider{registry()}, nil
	case ImageSourceDocker:
		return []image.Provider{docker.NewDaemonProvider(tmp, ref, platform)}, nil
	case ImageSourcePodman:
		return []image.Provider{podman.NewDaemonProvider(tmp, ref, platform)}, nil
	case ImageSourceArchive:
		return archive(), nil
	case ImageSourceOCIDir:
		return []image.Provider{oci.NewDirectoryProvider(tmp, ref)}, nil
	case "":
		if fi, err := os.Stat(ref); err == nil {
			if fi.IsDir() {
				return []image.Provider{oci.NewDirectoryProvider(tmp, ref)}, nil
			}
			return archive(), nil
		}
		return []image.Provider{
			docker.NewDaemonProvider(tmp, ref, platform),
			podman.NewDaemonProvider(tmp, ref, platform),
			registry(),
		}, nil
	}
	return nil, fmt.Errorf("%w %q (want %s)", ErrImageSource, src, strings.Join(ImageSources, ", "))
}
