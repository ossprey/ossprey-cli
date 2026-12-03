package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ossprey/ossprey-cli/internal/alert"
	"github.com/ossprey/ossprey-cli/internal/ansi"
	"github.com/ossprey/ossprey-cli/internal/brewscan"
	"github.com/ossprey/ossprey-cli/internal/check"
	"github.com/ossprey/ossprey-cli/internal/client"
	"github.com/ossprey/ossprey-cli/internal/env"
	"github.com/ossprey/ossprey-cli/internal/forward"
	"github.com/ossprey/ossprey-cli/internal/gitscan"
	monitorpkg "github.com/ossprey/ossprey-cli/internal/monitor"
	"github.com/ossprey/ossprey-cli/internal/ossbom"
	"github.com/ossprey/ossprey-cli/internal/progress"
	"github.com/ossprey/ossprey-cli/internal/registry"
	"github.com/ossprey/ossprey-cli/internal/scan"
	"github.com/ossprey/ossprey-cli/internal/severity"
	"github.com/ossprey/ossprey-cli/internal/submit"
	"github.com/ossprey/ossprey-cli/internal/update"
	"github.com/ossprey/ossprey-cli/internal/warn"
)

var version = "0.0.0-dev"

const defaultAPIURL = "https://api.ossprey.com"

// scanTimeout resolves the whole-scan deadline from --timeout, else OSSPREY_SCAN_TIMEOUT, else none: an interactive scan has no external budget to beat.
func scanTimeout(flag time.Duration) time.Duration {
	if flag > 0 {
		return flag
	}
	if d, err := time.ParseDuration(strings.TrimSpace(os.Getenv("OSSPREY_SCAN_TIMEOUT"))); err == nil && d > 0 {
		return d
	}
	return 0
}

// scanDepth resolves the directory depth limit from --depth when typed, else
// OSSPREY_SCAN_DEPTH, else 0 (the whole tree). A typed --depth 0 turns off a
// limit the environment sets. A bad typed value is an error; a bad variable is
// a warning and the whole tree, since it may be set in a pipeline the user
// does not control and reading more only checks more.
func scanDepth(flag int, typed bool) (int, error) {
	if typed {
		if flag < 0 {
			return 0, fmt.Errorf("--depth must be 0 (no limit) or more, got %d", flag)
		}
		return flag, nil
	}
	d, _, err := env.ScanDepth()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ossprey: warning: %v; scanning the whole tree\n", err)
		return 0, nil
	}
	return d, nil
}

func main() {
	ansi.Enable(os.Stdout)
	ansi.Enable(os.Stderr)
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "ossprey: fatal: %v\n%s\n", r, debug.Stack())
			os.Exit(2)
		}
	}()

	// What --version prints and what every scan submission reports, from the
	// one ldflag-injected value, so the two cannot drift.
	client.Version = version

	// One collector for the whole run. It is built before cobra parses -v, so
	// the root's PersistentPreRun raises it once the flag is known.
	ctx := warn.NewContext(context.Background(), false)

	root := newRootCmd()
	err := root.ExecuteContext(ctx)
	// Safety net. Every path that reaches a verdict drains first, so this
	// normally prints nothing; it exists so a path that forgot cannot swallow a
	// warning outright.
	fmt.Fprint(os.Stderr, warn.Drain(ctx))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		// 2, not 1: exit 1 means malware and nothing else, so a failed scan
		// must never read as a detection (or a detection as a failed scan).
		os.Exit(2)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "ossprey",
		Short:         "Ossprey supply-chain scanner",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			if verboseRequested(cmd) {
				warn.SetVerbose(cmd.Context())
			}
		},
		PersistentPostRun: func(cmd *cobra.Command, _ []string) {
			notifyLatestVersion(cmd)
		},
	}

	root.AddCommand(newInitCmd())
	root.AddCommand(newScanCmd())
	root.AddCommand(newCheckCmd())
	root.AddCommand(newLoginCmd())
	root.AddCommand(newLogoutCmd())
	root.AddCommand(newWhoamiCmd())
	root.AddCommand(newUpdateCmd())
	root.AddCommand(newShimCmd())
	root.AddCommand(newTrustCmd())
	root.AddCommand(newPrecommitCmdWithHooks())
	for _, bin := range forward.Managers() {
		root.AddCommand(newForwardCmd(bin))
	}
	root.AddCommand(newGitCmd())
	root.AddCommand(newBrewCmd())

	return root
}

var updateNoticeFn = update.Notice

func notifyLatestVersion(cmd *cobra.Command) {
	if cmd.Name() == "update" {
		return
	}
	// A forwarder's budget is one line of its own (see internal/forward), and a
	// "new version available" notice after every `npm install` would be a
	// second. Verbose runs still see it. The wrappers (package managers, git) are
	// the only commands that disable flag parsing.
	if cmd.DisableFlagParsing && !env.Verbose() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = updateNoticeFn(ctx, update.NoticeOptions{
		Current: version,
		Out:     os.Stderr,
	})
}

func newScanCmd() *cobra.Command {
	var (
		output          string
		reportPath      string
		verbose         bool
		local           bool
		dryRunSafe      bool
		dryRunMalicious bool
		failOn          string
		onTooLarge      string
		apiURL          string
		apiKey          string
		noVersionLookup bool
		skipCI          bool
		passive         bool
		cacheScanOnly   bool
		monitorID       string
		timeout         time.Duration
		depth           int
		imageRef        string
		imageSource     string
		imagePlatform   string
	)

	cmd := &cobra.Command{
		Use:   "scan [path | --image REF]",
		Short: "Catalogue a directory or container image and emit an OSSBOM",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if skipCI || env.SkipCI() {
				fmt.Println("Ossprey scan skipped (skip-ci)")
				return nil
			}
			// A monitor id names where the scan should land and cannot fetch a
			// verdict, so it always implies passive.
			monitor := monitorID
			fromEnv := false
			if monitor == "" {
				monitor = env.MonitorID()
				fromEnv = monitor != ""
			}
			// Passive asked for on the command line is a choice; passive
			// inherited from the environment is a pipeline setting somebody
			// else made, possibly years ago. They are refused differently
			// below, so keep them apart.
			passiveTyped := passive || cacheScanOnly || monitorID != ""
			passiveMode := passiveTyped || env.Passive() || monitor != ""

			// Validated here, before passive mode's fail-open can swallow it. A
			// monitor id names where the scan should land, so a typo must be an
			// error the user sees, not a warning on a scan that went nowhere.
			if monitor != "" && !monitorpkg.ValidToken(monitor) {
				return invalidMonitorErr(monitor)
			}
			if monitor != "" {
				warnMonitorInEffect(monitor, fromEnv)
			}

			path := "."
			if len(args) == 1 {
				path = args[0]
			}
			if err := checkImageFlags(cmd, imageRef, len(args) == 1); err != nil {
				return err
			}
			target := path
			if imageRef != "" {
				target = imageRef
			}

			// --local owns stdout and never reaches a verdict, so there is no
			// report to write; refuse the combination rather than leave an
			// empty or stale file behind for CI to read as "clean".
			if local && reportPath != "" {
				return errors.New("--local and --report are mutually exclusive: --local exits before any verdict")
			}

			// Same reason: a passive scan submits and returns without fetching
			// findings, so a report file would claim a verdict nobody checked.
			// Refused when the user typed both -- but only then. The env vars
			// are set in pipelines we do not control, and an upgrade that
			// starts failing their builds is the one thing passive mode exists
			// to never do, so there the older flag wins with a warning.
			if reportPath != "" && passiveMode {
				if passiveTyped {
					return errors.New("--passive and --report are mutually exclusive: a passive scan never reaches a verdict")
				}
				fmt.Fprintf(os.Stderr, "ossprey: warning: passive mode is set in the environment, so no report was written to %s: a passive scan never reaches a verdict.\n", reportPath)
				reportPath = ""
			}
			if local && passiveMode {
				if passiveTyped {
					return errors.New("--passive and --local are mutually exclusive: --local never submits the scan")
				}
				fmt.Fprintln(os.Stderr, "ossprey: warning: passive mode is set in the environment, but --local never submits a scan; nothing was sent.")
			}

			override, err := parseFloorOverride(failOn)
			if err != nil {
				return err
			}
			// A passive scan reaches no verdict, so an environment setting is
			// not read there; a typed flag is still checked.
			tooLargePolicy := scan.TooLargeBlock
			if !passiveMode || onTooLarge != "" {
				if tooLargePolicy, err = resolveTooLargePolicy(onTooLarge); err != nil {
					return err
				}
			}
			maxDepth, err := scanDepth(depth, cmd.Flags().Changed("depth"))
			if err != nil {
				return err
			}

			// Cataloguing is the other long silent stretch of a scan, and on a
			// project whose ranges have to be resolved through uv or npm it is
			// the longer one. --local is left silent: it is the machine-facing
			// mode, and the invariant that it announces nothing is worth more
			// than an indicator on a run whose output is being piped anyway.
			catalogued := func() {}
			if !local {
				catalogued = progress.Catalog(progressOut)
			}

			var imageProgress io.Writer
			if verbose || env.Verbose() {
				imageProgress = progressOut
			}
			sbom, err := scan.Run(cmd.Context(), scan.Options{
				Path:              path,
				Verbose:           verbose,
				SkipVersionLookup: noVersionLookup,
				Timeout:           scanTimeout(timeout),
				MaxDepth:          maxDepth,
				Trust:             loadTrust(os.Stderr),
				Image:             imageRef,
				ImageSource:       imageSource,
				ImagePlatform:     imagePlatform,
				Progress:          imageProgress,
			})
			catalogued()
			if err != nil {
				// Passive monitoring runs in front of other people's work, so a
				// cataloguing failure is reported and shrugged off rather than
				// turned into a non-zero exit somebody has to chase.
				if passiveMode {
					fmt.Fprintf(os.Stderr, "ossprey: warning: could not catalogue %s: %v\n", target, err)
					return nil
				}
				return err
			}
			flushWarnings(cmd.Context())

			// --local: dump SBOM JSON to stdout and exit. Nothing else.
			if local {
				return sbom.Encode(os.Stdout)
			}

			// Vulnerability source:
			//  --dry-run-malicious: inject fake vuln locally
			//  --dry-run-safe:      no vulns
			//  default:             submit to API, copy returned vulns onto sbom
			if (dryRunMalicious || dryRunSafe) && passiveMode {
				fmt.Fprintln(os.Stderr, "ossprey: warning: dry run, so no scan was submitted; passive mode had no effect.")
			}
			switch {
			case dryRunMalicious:
				if err := scan.InjectTestVulnerability(sbom); err != nil {
					return err
				}
			case dryRunSafe:
				// no-op
			case passiveMode:
				stop := progress.Submit(progressOut, len(sbom.Components))
				err := submit.Post(cmd.Context(), sbom, apiURL, apiKey, monitor)
				stop()
				if err != nil {
					fmt.Fprintf(os.Stderr, "ossprey: warning: could not post scan: %v\n", err)
				} else {
					fmt.Println("Scan submitted; results will appear in the Ossprey dashboard")
				}
			default:
				stop := progress.Scan(progressOut, len(sbom.Components))
				err := submit.Validate(cmd.Context(), sbom, apiURL, apiKey)
				stop()
				if err != nil {
					if skipped, ok := printSkipped(err); ok {
						return writeReport(reportPath, scan.SkippedReport(sbom, resolveFloor(sbom.FailingSeverityFloor, override), skipped.Message, skipped.ResetAt))
					}
					return err
				}
			}

			if output != "" {
				f, err := os.Create(output)
				if err != nil {
					return fmt.Errorf("create output: %w", err)
				}
				defer f.Close()
				if err := sbom.Encode(f); err != nil {
					return err
				}
			}

			// A passive scan deliberately reaches no verdict, so there is nothing
			// to report and nothing to exit non-zero over.
			if passiveMode {
				return nil
			}

			floor := resolveFloor(sbom.FailingSeverityFloor, override)

			// Written before the exit below: a malware verdict is exactly the
			// one CI most needs the report for.
			flushWarnings(cmd.Context())

			if err := writeReport(reportPath, scan.NewReport(sbom, floor, tooLargePolicy)); err != nil {
				return err
			}

			// Both are printed before either exits; malware's exit 1 wins.
			hasMalware := reportMalware(sbom, floor)
			tooLarge := reportUnverified(sbom, tooLargePolicy, verbose || env.Verbose())
			if hasMalware {
				os.Exit(1)
			}
			if tooLarge != nil {
				return tooLarge
			}

			fmt.Println(noMalwareLine(sbom))
			return nil
		},
	}

	cmd.Flags().StringVarP(&output, "output", "o", "", "write SBOM to file")
	cmd.Flags().StringVar(&reportPath, "report", "", "write a JSON verdict report (verdict + findings) to file")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "list every warned package and manifest, and the full output of any resolver that failed (or OSSPREY_VERBOSE=1)")
	cmd.Flags().BoolVar(&local, "local", false, "dump SBOM JSON to stdout and exit (no API submission, no verdict)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "fail on findings at or above this severity (Info, Low, Medium, High, Critical), overriding the account's floor for this run")
	cmd.Flags().StringVar(&onTooLarge, "on-too-large", "", "what a package Ossprey could not verify (too large, or its analysis failed) does: warn (default), block or allow (or OSSPREY_ON_TOO_LARGE)")
	cmd.Flags().BoolVar(&dryRunSafe, "dry-run-safe", false, "skip API submission; emit empty vulnerability list")
	cmd.Flags().BoolVar(&dryRunMalicious, "dry-run-malicious", false, "skip API submission; inject test vulnerability against first component")
	cmd.Flags().BoolVar(&noVersionLookup, "no-version-lookup", false, "don't query the registry to resolve unpinned dependencies; leave them versionless")
	cmd.Flags().IntVar(&depth, "depth", 0, "read only this many directory levels: 1 is the scanned directory's own files (or OSSPREY_SCAN_DEPTH; 0 disables)")
	cmd.Flags().DurationVar(&timeout, "timeout", 0, "give up cataloging after this long and emit what resolved (or OSSPREY_SCAN_TIMEOUT; 0 disables)")
	cmd.Flags().StringVar(&imageRef, "image", "", "scan a container image (registry reference, local image, OCI/Docker archive or OCI layout) instead of a directory")
	cmd.Flags().StringVar(&imageSource, "image-source", "", "where --image is read from: "+strings.Join(scan.ImageSources, ", ")+" (default: detect)")
	cmd.Flags().StringVar(&imagePlatform, "image-platform", "", "platform of a multi-arch --image, e.g. linux/arm64 (default: the host's)")
	cmd.Flags().StringVar(&apiURL, "url", defaultAPIURL, "Ossprey API URL")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "Ossprey API key (or OSSPREY_API_KEY / API_KEY env var; optional after `ossprey login`)")
	cmd.Flags().BoolVar(&skipCI, "skip-ci", false, "skip the Ossprey scan entirely and exit 0 (or OSSPREY_SKIP_CI env var)")
	cmd.Flags().BoolVar(&passive, "passive", false, "submit the scan for the dashboard without waiting for a verdict; always exits 0 (or OSSPREY_PASSIVE env var)")
	cmd.Flags().StringVar(&monitorID, "monitor", "", "submit passively through a monitor's id, with no login or API key (or OSSPREY_MONITOR_ID env var)")
	// The original CI-facing spelling of --passive. Hidden rather than removed:
	// it is set in pipelines we do not control, so it keeps working, but there
	// is only one name left to teach.
	cmd.Flags().BoolVar(&cacheScanOnly, "ci-cache-scan-only", false, "deprecated alias for --passive")
	_ = cmd.Flags().MarkHidden("ci-cache-scan-only")
	cmd.MarkFlagsMutuallyExclusive("skip-ci", "passive", "ci-cache-scan-only")
	cmd.MarkFlagsMutuallyExclusive("skip-ci", "monitor")
	// The two dry-run flags name different outcomes, and the switch below picks
	// malicious first: passing both silently ran the opposite of what
	// --dry-run-safe asked for.
	cmd.MarkFlagsMutuallyExclusive("dry-run-safe", "dry-run-malicious")
	// --depth limits a directory walk; an image has no tree to limit.
	cmd.MarkFlagsMutuallyExclusive("image", "depth")

	return cmd
}

// checkImageFlags refuses --image beside a path, and the image options
// without --image, so a scan never quietly reads something other than what
// was named.
func checkImageFlags(cmd *cobra.Command, image string, hasPath bool) error {
	// An unset variable in `--image "$REF"` must not quietly scan the directory.
	if image == "" && cmd.Flags().Changed("image") {
		return errors.New("--image is empty: name an image reference, archive or OCI layout")
	}
	if image == "" {
		for _, f := range []string{"image-source", "image-platform"} {
			if cmd.Flags().Changed(f) {
				return fmt.Errorf("--%s needs --image", f)
			}
		}
		return nil
	}
	if hasPath {
		return errors.New("--image and a path are mutually exclusive: scan one or the other")
	}
	if s, _ := cmd.Flags().GetString("image-source"); s != "" && !slices.Contains(scan.ImageSources, s) {
		return fmt.Errorf("--image-source %q is not one of %s", s, strings.Join(scan.ImageSources, ", "))
	}
	return nil
}

// resolveGitHubFn pins a github check to a commit. A test seam.
var resolveGitHubFn = gitscan.ResolvePublicCommit

// newCheckCmd scans explicitly-named packages by ecosystem + name[@version],
// without needing a project directory.
func newCheckCmd() *cobra.Command {
	var (
		ecosystem       string
		apiURL          string
		apiKey          string
		reportPath      string
		dryRunSafe      bool
		dryRunMalicious bool
		failOn          string
		onTooLarge      string
	)

	cmd := &cobra.Command{
		Use:   "check --eco-system <pypi|npm|cargo|github> <name[@version]>...",
		Short: "Check named packages for malware without a project directory",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if ecosystem == "" {
				return errors.New("--eco-system is required (pypi, npm, cargo or github)")
			}

			override, err := parseFloorOverride(failOn)
			if err != nil {
				return err
			}
			tooLargePolicy, err := resolveTooLargePolicy(onTooLarge)
			if err != nil {
				return err
			}

			specs := make([]check.Spec, 0, len(args))
			for _, a := range args {
				s, err := check.ParseSpec(ecosystem, a)
				if err != nil {
					return err
				}
				// A repo is checked at one commit, so the ref must resolve to one; any lookup failure is an error.
				if s.Ecosystem == "github" {
					if s.Version == "" {
						return fmt.Errorf("cannot check %q: github needs a ref (%s@<sha|tag|branch>)", a, s.Name)
					}
					sha, err := resolveGitHubFn(cmd.Context(), s.Name, s.Version)
					if err != nil {
						return fmt.Errorf("look up %s@%s on GitHub: %w", s.Name, s.Version, err)
					}
					if sha != s.Version {
						fmt.Fprintf(os.Stderr, "ossprey: %s@%s is commit %s\n", s.Name, s.Version, sha)
					}
					s.Version = sha
				}
				// crates.io folds case and '-'/'_' into one crate, while the malware lookup matches names exactly.
				if s.Ecosystem == "cargo" {
					name, v, err := registry.CanonicalCrate(cmd.Context(), s.Name, s.Version)
					switch {
					case err == nil:
						s.Name, s.Version = name, v
					case s.Version != "" && errors.Is(err, registry.ErrNotFound):
						// crates.io deletes a malicious crate, so a pinned crate it no longer has is checked as typed.
					default:
						return fmt.Errorf("look up crate %s on crates.io: %w", s.Name, err)
					}
				}
				// `check` resolves latest for unpinned packages, failing closed:
				// if we can't pin a version we can't honestly check it.
				if s.Version == "" {
					v, err := registry.Resolve(cmd.Context(), s.Ecosystem, s.Name, s.Constraint)
					if err != nil {
						return fmt.Errorf("resolve version of %s: %w", s.Name, err)
					}
					s.Version = v
				}
				specs = append(specs, s)
			}

			// Only the real thing gets an indicator: a dry run reaches its
			// verdict locally and returns before there is anything to wait for.
			stop := func() {}
			if !dryRunSafe && !dryRunMalicious {
				stop = progress.Scan(progressOut, len(specs))
			}
			sbom, err := check.Run(cmd.Context(), check.Options{
				Specs:           specs,
				APIURL:          apiURL,
				APIKey:          apiKey,
				DryRunSafe:      dryRunSafe,
				DryRunMalicious: dryRunMalicious,
			})
			stop()
			if err != nil {
				if skipped, ok := printSkipped(err); ok {
					// sbom is nil when Run failed, so there is no component
					// count to report — only the skip itself.
					return writeReport(reportPath, scan.SkippedReport(
						ossbom.New(ossbom.Environment{}), resolveFloor("", override), skipped.Message, skipped.ResetAt))
				}
				return err
			}

			flushWarnings(cmd.Context())

			floor := resolveFloor(sbom.FailingSeverityFloor, override)

			if err := writeReport(reportPath, scan.NewReport(sbom, floor, tooLargePolicy)); err != nil {
				return err
			}

			// Both are printed before either exits; malware's exit 1 wins.
			hasMalware := reportMalware(sbom, floor)
			tooLarge := reportUnverified(sbom, tooLargePolicy, env.Verbose())
			if hasMalware {
				os.Exit(1)
			}
			if tooLarge != nil {
				return tooLarge
			}

			fmt.Println(noMalwareLine(sbom))
			return nil
		},
	}

	cmd.Flags().StringVarP(&ecosystem, "eco-system", "e", "", "package ecosystem: pypi, npm, cargo or github (required)")
	cmd.Flags().StringVar(&reportPath, "report", "", "write a JSON verdict report (verdict + findings) to file")
	cmd.Flags().StringVar(&apiURL, "url", defaultAPIURL, "Ossprey API URL")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "Ossprey API key (or OSSPREY_API_KEY / API_KEY env var; optional after `ossprey login`)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "fail on findings at or above this severity (Info, Low, Medium, High, Critical), overriding the account's floor for this run")
	cmd.Flags().StringVar(&onTooLarge, "on-too-large", "", "what a package Ossprey could not verify (too large, or its analysis failed) does: warn (default), block or allow (or OSSPREY_ON_TOO_LARGE)")
	cmd.Flags().BoolVar(&dryRunSafe, "dry-run-safe", false, "skip API submission; emit empty vulnerability list")
	cmd.Flags().BoolVar(&dryRunMalicious, "dry-run-malicious", false, "skip API submission; inject test vulnerability against first package")
	// Same reason as scan: malicious wins the switch, so the pair is a silently
	// wrong run rather than a no-op.
	cmd.MarkFlagsMutuallyExclusive("dry-run-safe", "dry-run-malicious")

	return cmd
}

// newForwardCmd wraps a package manager (npm/yarn/pip/poetry/uv): it checks the
// named packages, blocks on malware, and otherwise execs the real manager.
// Flag parsing is disabled so every argument reaches the real manager untouched;
// configuration comes from OSSPREY_API_URL / OSSPREY_API_KEY env vars.
func newForwardCmd(bin string) *cobra.Command {
	return &cobra.Command{
		Use:                bin + " [args...]",
		Short:              "Check then forward to " + bin + " (blocks install on malware)",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			apiURL := os.Getenv("OSSPREY_API_URL")
			if apiURL == "" {
				apiURL = defaultAPIURL
			}
			// Validated here for the same reason `scan` validates it: past this
			// point passive mode's fail-open turns a typo into a warning, and a
			// fleet reports nothing forever while every install exits 0. A
			// malformed id is a configuration error, not a failed scan.
			monitor := env.MonitorID()
			if monitor != "" && !monitorpkg.ValidToken(monitor) {
				return invalidMonitorErr(monitor)
			}
			passive := env.Passive() || monitor != ""
			err := forward.Run(cmd.Context(), forward.Options{
				Bin:        bin,
				Args:       args,
				APIURL:     apiURL,
				APIKey:     os.Getenv("OSSPREY_API_KEY"),
				SkipCI:     env.SkipCI(),
				Passive:    env.Passive() || monitor != "",
				MonitorID:  monitor,
				Trust:      loadTrust(os.Stderr),
				OnTooLarge: wrapperTooLargePolicy(passive),
			})
			return forwardResult(err)
		},
	}
}

// newGitCmd wraps git: a clone or pull of a public GitHub repository is
// checked (the repository itself, not its deps) before git runs. Shimmed only
// on request (`ossprey shim install --git`).
func newGitCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "git [args...]",
		Short:              "Check a public GitHub repo on clone/pull, then forward to git",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			apiURL := os.Getenv("OSSPREY_API_URL")
			if apiURL == "" {
				apiURL = defaultAPIURL
			}
			monitor := env.MonitorID()
			if monitor != "" && !monitorpkg.ValidToken(monitor) {
				return invalidMonitorErr(monitor)
			}
			passive := env.Passive() || monitor != ""
			err := gitscan.Run(cmd.Context(), gitscan.Options{
				Args:       args,
				APIURL:     apiURL,
				APIKey:     os.Getenv("OSSPREY_API_KEY"),
				SkipCI:     env.SkipCI(),
				Passive:    env.Passive() || monitor != "",
				MonitorID:  monitor,
				OnTooLarge: wrapperTooLargePolicy(passive),
			})
			return forwardResult(err)
		},
	}
}

// newBrewCmd wraps brew: a formula install checks the GitHub repositories
// the formula and its dependencies build from. Shimmed only on request.
func newBrewCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "brew [args...]",
		Short:              "Check a formula's GitHub source repos on install, then forward to brew",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			apiURL := os.Getenv("OSSPREY_API_URL")
			if apiURL == "" {
				apiURL = defaultAPIURL
			}
			monitor := env.MonitorID()
			if monitor != "" && !monitorpkg.ValidToken(monitor) {
				return invalidMonitorErr(monitor)
			}
			passive := env.Passive() || monitor != ""
			err := brewscan.Run(cmd.Context(), brewscan.Options{
				Args:       args,
				APIURL:     apiURL,
				APIKey:     os.Getenv("OSSPREY_API_KEY"),
				SkipCI:     env.SkipCI(),
				Passive:    env.Passive() || monitor != "",
				MonitorID:  monitor,
				OnTooLarge: wrapperTooLargePolicy(passive),
			})
			return forwardResult(err)
		},
	}
}

// forwardResult maps a wrapper's error to its exit: 1 on malware, 2 on a
// package the platform could not verify, the real tool's own code when it failed.
func forwardResult(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, forward.ErrBlocked):
		os.Exit(1)
	case errors.Is(err, forward.ErrUnverified):
		// Not 1: that is malware alone. The refusal is already printed.
		os.Exit(2)
	default:
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		if reportSkipped(err) {
			return nil
		}
		return err
	}
	return nil
}

// noMalwareLine states how much was actually covered: an SBOM can carry
// components in an ecosystem the platform does not scan, and a bare "No malware
// found" would imply those were checked too.
func noMalwareLine(sbom *ossbom.SBOM) string {
	unscanned := sbom.Unverified()
	if unscanned <= 0 {
		return "No malware found"
	}
	scanned := len(sbom.Components) - unscanned
	if scanned < 0 {
		scanned = 0
	}
	return fmt.Sprintf("No malware found in %d of %d packages", scanned, len(sbom.Components))
}

// progressOut is where the "still working" indicator is drawn: stderr, never
// stdout. --local owns stdout for the OSSBOM and CI greps the verdict lines
// there, so an indicator that landed on either would corrupt a machine-readable
// stream to fix a human-readable one. Swappable for tests.
var progressOut io.Writer = os.Stderr

// reportMalware prints one "Error: ..." line per failing malware finding, plus a
// "Note: ..." line per informational one, and reports whether any finding fails.
// Shared by scan, check and init so the verdict wording and the exit decision
// cannot drift apart between them. Callers own the os.Exit(1) and their own
// success message.
//
// An informational finding is printed and then deliberately exits 0, the same
// posture as a quota skip: a real API result the user is told about but is not
// blocked by.
var verdictOut io.Writer = os.Stdout

func reportMalware(sbom *ossbom.SBOM, floor severity.Level) bool {
	summary, hasMalware := scan.MalwareReports(sbom, floor)
	profile := ansi.Detect(verdictOut)
	if hasMalware {
		fmt.Fprint(verdictOut, alert.Malware(summary.Alert(), "", profile))
	}
	for _, msg := range summary.Failing {
		fmt.Fprintln(verdictOut, profile.Red("Error: "+msg))
	}
	for _, msg := range summary.Informational {
		fmt.Fprintln(verdictOut, "Note: "+msg)
	}
	return hasMalware
}

// errUnverified fails a run, under the opt-in block policy, in which the
// platform could not verify a package (too large, or its analysis failed). An
// error, so exit 2 and not 1: exit 1 means malware and nothing else, and this
// is "could not verify", the same class as a scan that errored.
type errUnverified struct{ n int }

func (e errUnverified) Error() string {
	if e.n == 1 {
		return "Ossprey could not verify 1 package; failing closed"
	}
	return fmt.Sprintf("Ossprey could not verify %d packages; failing closed", e.n)
}

// reportUnverified prints the packages the platform could not verify (too
// large, or their analysis failed), worded for the
// policy, and returns errUnverified under block, nil otherwise. Printed beside a
// malware verdict too, so the user sees everything that was not verified;
// the caller decides the exit, and malware's exit 1 wins. Under allow the
// packages are named only when verbose.
func reportUnverified(sbom *ossbom.SBOM, policy scan.TooLargePolicy, verbose bool) error {
	lines := scan.UnverifiedReports(sbom)
	if len(lines) == 0 {
		return nil
	}
	profile := ansi.Detect(verdictOut)
	for _, msg := range lines {
		switch policy {
		case scan.TooLargeWarn:
			fmt.Fprintln(verdictOut, "Warning: "+msg)
		case scan.TooLargeAllow:
			// Treated as unchecked, like an unsupported package: the clean line
			// leaves it out of its count and, unless verbose, says nothing more.
			if verbose {
				fmt.Fprintln(verdictOut, "Note: "+msg+" (policy: "+env.OnTooLargeEnv+"=allow)")
			}
		default:
			fmt.Fprintln(verdictOut, profile.Red("Error: WARNING: "+msg))
		}
	}
	if policy == scan.TooLargeWarn || policy == scan.TooLargeAllow {
		return nil
	}
	return errUnverified{n: len(lines)}
}

// resolveTooLargePolicy reads --on-too-large, else OSSPREY_ON_TOO_LARGE, else
// warn. An unreadable value is an error naming where it came from, never a
// quiet fallback: whoever set it meant to change the default.
func resolveTooLargePolicy(flag string) (scan.TooLargePolicy, error) {
	if flag != "" {
		p, err := scan.ParseTooLargePolicy(flag)
		if err != nil {
			return "", fmt.Errorf("--on-too-large: %w", err)
		}
		return p, nil
	}
	p, err := scan.ParseTooLargePolicy(env.OnTooLarge())
	if err != nil {
		return "", fmt.Errorf("%s: %w", env.OnTooLargeEnv, err)
	}
	return p, nil
}

// wrapperTooLargePolicy is resolveTooLargePolicy for the forwarders, git and
// brew, which parse no flags. They call it only at the gate, so a typo refuses
// a gated install and never a command forwarded untouched (`npm run build`,
// `git status`, `brew list`). Not read at all in passive mode or with skip-ci,
// where nothing is gated.
func wrapperTooLargePolicy(passive bool) forward.TooLargePolicyFunc {
	return func() (scan.TooLargePolicy, error) {
		if passive || env.SkipCI() {
			return scan.TooLargeWarn, nil
		}
		return resolveTooLargePolicy("")
	}
}

// parseFloorOverride reads the per-run floor from --fail-on, or Unknown when this
// run sets none. Validated before the scan runs: a typo should cost a second,
// not a full catalogue and submit.
func parseFloorOverride(failOn string) (severity.Level, error) {
	if failOn == "" {
		return severity.Unknown, nil
	}
	lvl := severity.Parse(failOn)
	if lvl == severity.Unknown {
		return severity.Unknown, fmt.Errorf("--fail-on %q is not a severity level (want Info, Low, Medium, High or Critical)", failOn)
	}
	return lvl, nil
}

// resolveFloor is the severity at or above which a finding fails this run: the
// per-run override when there is one, else the floor the account is configured
// with, else the compiled-in default.
//
// Most specific wins, not strictest. Taking the lower of the two would quietly
// discard an override raised for one run, which is the commonest reason to set
// one; the account's own floor is the customer's choice either way.
func resolveFloor(served string, override severity.Level) severity.Level {
	if override != severity.Unknown {
		return override
	}
	return severity.ParseFloor(served)
}

// printSkipped prints a friendly quota-skip message and returns the typed
// error when err is a *client.ErrSkipped; ok is false otherwise. Callers treat
// a skip as success (exit 0) — a quota limit must not fail someone's build.
func printSkipped(err error) (skipped *client.ErrSkipped, ok bool) {
	if !errors.As(err, &skipped) {
		return nil, false
	}
	msg := "Ossprey scan skipped: " + skipped.Message
	if skipped.ResetAt != "" {
		msg = strings.TrimSuffix(msg, ".") + ". Quota resets at " + skipped.ResetAt + "."
	}
	fmt.Println(msg)
	return skipped, true
}

// reportSkipped reports whether err is a quota skip, printing the message.
func reportSkipped(err error) bool {
	_, ok := printSkipped(err)
	return ok
}

// writeReport writes the JSON report when --report asked for one. Never to
// stdout: `ossprey scan --local` puts the OSSBOM there and CI parses it.
func writeReport(path string, r scan.Report) error {
	if path == "" {
		return nil
	}
	return scan.WriteReport(path, r)
}

// warnMonitorInEffect says, every time, that this scan will not block.
//
// A monitor does two things worth announcing: it turns the malware gate off,
// and it files the scan under whoever owns the id rather than under this
// machine's own account. Both are the point when a person typed --monitor, and
// both are a takeover when OSSPREY_MONITOR_ID was set by someone else -- a
// shared runner, a workflow env: block, a stray export in an image. The two are
// indistinguishable from here, so neither is silent: the env case names the
// variable so an operator who did not set it can see where it came from.
func warnMonitorInEffect(monitor string, fromEnv bool) {
	source := "--monitor"
	if fromEnv {
		source = env.MonitorIDEnv
	}
	fmt.Fprintf(os.Stderr,
		"ossprey: passive monitor %s (via %s): malware will NOT fail this scan, and results go to that monitor's account.\n",
		monitorpkg.Redact(monitor), source)
}

// invalidMonitorErr is the one wording for a malformed id, built from the
// prefix it names so the message cannot outlive a change to the format.
func invalidMonitorErr(monitor string) error {
	return fmt.Errorf("invalid monitor id %q: expected %s followed by 64 hex characters",
		monitorpkg.Redact(monitor), monitorpkg.Prefix)
}

// verboseRequested reports whether this command was asked for verbose output.
//
// It reads the flag's value, not just whether it was set: cobra marks
// `--verbose=false` as changed too, so keying on Changed alone turned detail on
// for someone explicitly turning it off. Commands with no such flag say no, and
// the collector still honours OSSPREY_VERBOSE on its own.
func verboseRequested(cmd *cobra.Command) bool {
	verbose, err := cmd.Flags().GetBool("verbose")
	return err == nil && verbose
}

// flushWarnings prints the run's collected warnings. Called once the catalogue
// is done and before anything that counts as a verdict, so the thing a
// developer has to act on is the last thing on screen.
func flushWarnings(ctx context.Context) {
	fmt.Fprint(os.Stderr, warn.Drain(ctx))
}
