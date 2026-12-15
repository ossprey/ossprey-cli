package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ossprey/ossprey-cli/internal/apitext"
	"github.com/ossprey/ossprey-cli/internal/auth"
	"github.com/ossprey/ossprey-cli/internal/client"
	"github.com/ossprey/ossprey-cli/internal/env"
	"github.com/ossprey/ossprey-cli/internal/precommit"
	"github.com/ossprey/ossprey-cli/internal/scan"
	"github.com/ossprey/ossprey-cli/internal/severity"
	"github.com/ossprey/ossprey-cli/internal/submit"
)

// defaultPrecommitCheckTimeout bounds the whole known-bad lookup. A
// pre-commit hook runs on every `git commit`, so the network budget is tight
// — but it must also cover the API's cold start. Measured in production: the
// first check after the backend Lambda goes idle takes ~6-7s end-to-end
// (first-invocation handler cost, plus a possible Auth0 token refresh
// client-side), while warm checks take 0.3-0.5s. The old 5s budget made
// every post-idle commit silently fail open, so the default is 10s: warm
// commits never feel it, cold ones get checked instead of skipped.
const defaultPrecommitCheckTimeout = 10 * time.Second

// precommitCheckTimeout returns the check budget, honoring the
// OSSPREY_PRECOMMIT_TIMEOUT env var (a Go duration string like "3s" or
// "15s"). An unset, unparseable, or non-positive value falls back to the
// default without a warning — this runs inside a git hook, and a typo'd env
// var must never make committing noisier or break it.
func precommitCheckTimeout() time.Duration {
	if v := os.Getenv("OSSPREY_PRECOMMIT_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return defaultPrecommitCheckTimeout
}

// Test seams, mirroring internal/forward's execFn/checkFn pattern.
var (
	precommitDeltaFn = func(ctx context.Context, dir string) (precommit.Delta, error) {
		return precommit.StagedDelta(ctx, dir, loadTrust(os.Stderr))
	}
	precommitCheckFn = checkMalwarePurls
	// precommitLoginFn reports whether an `ossprey login` session is stored.
	// A seam so tests don't touch the real credential store.
	precommitLoginFn = func() error { _, err := auth.Load(); return err }
)

// checkMalwarePurls is the default precommitCheckFn: one client, one
// (batched) CheckMalware call under the hook's deadline. Credentials resolve
// through submit.NewClient — the exact order the scan path uses (--api-key,
// then the stored `ossprey login` session, then OSSPREY_API_KEY / API_KEY).
func checkMalwarePurls(ctx context.Context, apiURL, apiKey string, purls []string) (client.MalwareCheck, error) {
	// The timeout wraps credential resolution too, not just the lookup:
	// submit.NewClient may refresh an expired `ossprey login` token over
	// HTTP (auth.AccessToken), and on the raw command context that refresh
	// could stall `git commit` for the HTTP client's full ~30s before
	// failing open. Everything network-shaped in this hook shares the one
	// budget.
	ctx, cancel := context.WithTimeout(ctx, precommitCheckTimeout())
	defer cancel()
	c, err := submit.NewClient(ctx, apiURL, apiKey)
	if err != nil {
		return client.MalwareCheck{}, err
	}
	return c.CheckMalware(ctx, purls)
}

// hasPrecommitCredentials reports whether any credential source that
// submit.NewClient consults is available: the --api-key flag, an environment
// API key, or a stored `ossprey login` session. Used only for the fail-open
// early exit; the actual resolution happens inside submit.NewClient.
func hasPrecommitCredentials(apiKey string) bool {
	if apiKey != "" || client.APIKeyFromEnv() != "" {
		return true
	}
	return precommitLoginFn() == nil
}

// newPrecommitCmd is the command a git pre-commit hook invokes. It diffs the
// staged dependency manifests against HEAD and checks only the packages the
// commit introduces against the known-malware lookup.
//
// Exit-code semantics deliberately differ from `scan` (where errors exit 2):
// this runs on every commit, so anything that is not a confirmed malware hit
// — no API key or login session, network outage, endpoint not deployed, git
// trouble — fails
// OPEN with a one-line warning and exit 0. A scanner that can break `git
// commit` gets ripped out (same convention as the PATH shims). A package the
// lookup answered as unavailable follows the unavailable policy: warn by
// default, or exit 2 under an opt-in block, as a too-large package follows
// --on-too-large elsewhere.
func newPrecommitCmd() *cobra.Command {
	var (
		apiURL        string
		apiKey        string
		onUnavailable string
		verbose       bool
	)

	cmd := &cobra.Command{
		Use:   "precommit",
		Short: "Git pre-commit hook: block commits that stage known-malicious packages",
		Long: `Check the dependencies added or version-bumped by the staged changes
against Ossprey's known-malware list, and block the commit on a hit.

Intended to be run from a git pre-commit hook. Silent when the commit is
clean.

Exit codes:
  0  no known-malicious packages staged, or the check was skipped (no API key
     or login session, network/API error, not a git repo) — the check fails
     open so it can never break committing
  1  one or more staged packages are known-malicious
  2  a staged package could not be checked because Ossprey's known-malware
     data was unavailable for it, only under an opt-in --on-unavailable block
     (the default, warn, lets the commit through)

This hook grades at the compiled-in default floor, Info, so a known-malicious
package blocks whatever its grade. Anything we cannot grade blocks too.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if code := runPrecommit(cmd.Context(), apiURL, apiKey, onUnavailable, verbose, os.Stderr); code != 0 {
				os.Exit(code)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&apiURL, "url", envOr("OSSPREY_API_URL", defaultAPIURL), "Ossprey API URL (or OSSPREY_API_URL env var)")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "Ossprey API key (or OSSPREY_API_KEY / API_KEY env var)")
	cmd.Flags().StringVar(&onUnavailable, "on-unavailable", "", "what a package the lookup could not check does: warn (default), block or allow (or "+env.OnUnavailableEnv+")")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "report progress even when the commit is clean")

	return cmd
}

// runPrecommit does the work and returns the exit code: 1 for a confirmed
// malware hit, 2 for a package the lookup could not check under the block
// policy, 0 otherwise. Every other failure fails open (warning on w, 0).
// Default output on a clean commit is nothing at all — a hook that chats on
// every commit is noise.
func runPrecommit(ctx context.Context, apiURL, apiKey, onUnavailable string, verbose bool, w io.Writer) int {
	if !hasPrecommitCredentials(apiKey) {
		fmt.Fprintln(w, "ossprey: no API key or login session (set OSSPREY_API_KEY or run `ossprey login`); skipping pre-commit malware check")
		return 0
	}

	delta, err := precommitDeltaFn(ctx, ".")
	if err != nil {
		fmt.Fprintf(w, "ossprey: could not read staged changes (%v); skipping pre-commit malware check\n", err)
		return 0
	}

	// Only send pinned packages. A versionless entry means the manifest
	// declares a range with no lockfile pinning it — resolving "latest" here
	// could block a commit over a version the developer will never install.
	// Commit-time false blocks are the product risk, so skip them.
	if delta.Trusted > 0 && verbose {
		fmt.Fprintf(w, "ossprey: %d staged package(s) from trusted sources; not checked\n", delta.Trusted)
	}
	byPurl := make(map[string]staged)
	var purls []string
	// A crate also sent bare, as one from a host cargo may map to crates.io is, counts as checked.
	bare, marked := map[string]bool{}, map[string]bool{}
	for _, p := range delta.Packages {
		if len(p.Qualifiers) == 0 {
			bare[p.Type+"/"+p.Name+"@"+p.Version] = true
		}
	}
	for _, p := range delta.Packages {
		if p.Version == "" || p.Name == "" {
			continue
		}
		// A git or private-registry crate has no crates.io advisory, and its bare purl would be matched against one.
		if len(p.Qualifiers) > 0 {
			if id := p.Type + "/" + p.Name + "@" + p.Version; !bare[id] {
				marked[id] = true
			}
			continue
		}
		// Same purl shape as ossbom.ToMiniBOM: pkg:<type>/<name>@<version>,
		// with npm scoped names (@scope/name) passed through verbatim.
		purl := "pkg:" + p.Type + "/" + p.Name + "@" + p.Version
		if _, ok := byPurl[purl]; ok {
			continue
		}
		byPurl[purl] = staged{pkg: p}
		purls = append(purls, purl)
	}
	if len(marked) > 0 && verbose {
		fmt.Fprintf(w, "ossprey: %d staged crate(s) from git or a private registry; not checked\n", len(marked))
	}
	if len(purls) == 0 {
		if verbose {
			fmt.Fprintln(w, "ossprey: no new pinned dependencies staged; nothing to check")
		}
		return 0
	}

	res, err := precommitCheckFn(ctx, apiURL, apiKey, purls)
	partial := err != nil
	if err != nil {
		// A refusal (expired credential, role, removed access) fails open
		// like any outage, but says so plainly: it is not a clean commit,
		// and calling it "unavailable" would hide that it will not recover
		// on its own.
		refused := client.RefusalOf(err) != client.RefusalNone
		if len(res.Malicious) == 0 && len(res.Unavailable) == 0 {
			if refused {
				fmt.Fprintf(w, "ossprey: warning: Ossprey refused the malware check, so this commit was not checked: %v; allowing commit\n", err)
			} else {
				fmt.Fprintf(w, "ossprey: malware check unavailable (%v); allowing commit\n", err)
			}
			return 0
		}
		// What earlier batches answered still counts below: malware blocks,
		// and unavailable packages follow their policy. The failure only
		// means the rest of the packages were not checked.
		how := "the malware check failed"
		if refused {
			how = "Ossprey refused the malware check"
		}
		fmt.Fprintf(w, "ossprey: warning: %s part way, so some staged packages were not checked: %v\n", how, err)
	}
	hits := res.Malicious
	// A hit below the floor is reported without blocking; at the default floor,
	// Info, nothing is below it. An ungradable hit blocks whatever the floor.
	var blocking []client.MalwareHit
	for _, h := range hits {
		if severity.Parse(h.Severity).Fails() {
			blocking = append(blocking, h)
			continue
		}
		fmt.Fprintf(w, "ossprey: %s flagged for information only: %s\n",
			describePurl(h.Purl, byPurl), apitext.OneLine(h.Reason))
	}

	if len(blocking) > 0 {
		fmt.Fprintln(w, "ossprey: commit blocked — known malicious package(s) staged:")
		for _, h := range blocking {
			fmt.Fprintf(w, "  %s: %s\n", describePurl(h.Purl, byPurl), apitext.OneLine(h.Reason))
		}
		fmt.Fprintln(w, "Remove the package(s) and re-stage, or bypass at your own risk with `git commit --no-verify`.")
		// Malware always blocks, whatever the unavailable policy; the packages
		// left unchecked are named beside it under every policy, allow included,
		// with no advice to change the policy, since that would not help.
		reportUnavailable(w, res.Unavailable, byPurl, onUnavailable, true, true)
		return 1
	}

	unchecked := distinctPurls(res.Unavailable)
	if code := reportUnavailable(w, res.Unavailable, byPurl, onUnavailable, verbose, false); code != 0 {
		return code
	}
	// After a partial failure nothing says how many were answered, so no
	// count is claimed; the warning above already said what was not checked.
	if verbose && !partial {
		// An unavailable package is not counted as checked under any policy.
		fmt.Fprintf(w, "ossprey: %d staged package(s) checked, none known-malicious\n", max(len(purls)-unchecked, 0))
	}
	return 0
}

// reportUnavailable prints the packages /malware/check could not check,
// worded for the policy (--on-unavailable, else OSSPREY_ON_UNAVAILABLE), and
// returns 2 under block, 0 otherwise. Beside a malware block it names the
// packages without advising a policy change, which would not let the commit
// through; otherwise the advice names the setting the policy came from. The policy is read only when there is
// something to report, so a typo never touches a commit the lookup answered
// in full; an unreadable value is named and treated as block, as an
// unreadable --on-too-large is an error, never a quiet fallback.
func reportUnavailable(w io.Writer, unavailable []client.MalwareUnchecked, byPurl map[string]staged, flag string, verbose, malware bool) int {
	if len(unavailable) == 0 {
		return 0
	}
	policy, source, err := resolveUnavailablePolicy(flag)
	if err != nil {
		fmt.Fprintf(w, "ossprey: %v; treating it as block\n", err)
		policy = scan.UnavailableBlock
	}
	line := func(u client.MalwareUnchecked) string {
		return fmt.Sprintf("%s was not checked for malware: %s", describePurl(u.Purl, byPurl), apitext.OneLine(u.Reason))
	}
	switch policy {
	case scan.UnavailableWarn:
		for _, u := range unavailable {
			fmt.Fprintf(w, "ossprey: warning: %s\n", line(u))
		}
		return 0
	case scan.UnavailableAllow:
		if verbose {
			for _, u := range unavailable {
				fmt.Fprintf(w, "ossprey: %s (%s=allow)\n", line(u), source)
			}
		}
		return 0
	}
	fmt.Fprintln(w, "ossprey: commit blocked — staged package(s) could not be checked for malware:")
	for _, u := range unavailable {
		fmt.Fprintf(w, "  %s\n", line(u))
	}
	if malware {
		return 2
	}
	if source == env.OnUnavailableEnv {
		fmt.Fprintf(w, "Retry the commit, set %s=warn to let it through, or bypass at your own risk with `git commit --no-verify`.\n", source)
	} else {
		fmt.Fprintf(w, "Retry the commit, run the hook with %s=warn to let it through, or bypass at your own risk with `git commit --no-verify`.\n", source)
	}
	return 2
}

// resolveUnavailablePolicy reads --on-unavailable, else OSSPREY_ON_UNAVAILABLE,
// else warn, and returns where the policy came from (the flag or the
// variable), which also names an unreadable value. An unset variable reports
// the variable, since that is the setting a developer would change.
func resolveUnavailablePolicy(flag string) (scan.UnavailablePolicy, string, error) {
	const flagName = "--on-unavailable"
	if flag != "" {
		p, err := scan.ParseUnavailablePolicy(flag)
		if err != nil {
			return "", flagName, fmt.Errorf("%s: %w", flagName, err)
		}
		return p, flagName, nil
	}
	p, err := scan.ParseUnavailablePolicy(env.OnUnavailable())
	if err != nil {
		return "", env.OnUnavailableEnv, fmt.Errorf("%s: %w", env.OnUnavailableEnv, err)
	}
	return p, env.OnUnavailableEnv, nil
}

// distinctPurls counts the packages in an unavailable list, one per purl.
func distinctPurls(us []client.MalwareUnchecked) int {
	seen := make(map[string]bool, len(us))
	for _, u := range us {
		seen[u.Purl] = true
	}
	return len(seen)
}

// staged is a staged package indexed by the purl sent to the malware check, so a
// hit can be reported with the details the developer recognises.
type staged struct{ pkg precommit.Package }

// describePurl names a package the lookup returned, preferring the staged
// package's own details. Falls back to the raw purl when the server did not
// echo it back exactly as sent, rather than dropping it.
func describePurl(purl string, byPurl map[string]staged) string {
	if s, ok := byPurl[purl]; ok {
		return fmt.Sprintf("%s@%s (%s, from %s)", s.pkg.Name, s.pkg.Version, s.pkg.Type, s.pkg.Path)
	}
	// The matched branch above describes the package from the staged lockfile;
	// this one echoes the API's own purl, so it needs sanitising.
	name, version := splitHitPurl(purl)
	return fmt.Sprintf("%s@%s", apitext.OneLine(name), apitext.OneLine(version))
}

// splitHitPurl extracts (name, version) from "pkg:<type>/<name>@<version>".
// npm scoped names keep their @scope prefix, so cut at the LAST '@'.
func splitHitPurl(purl string) (string, string) {
	s := strings.TrimPrefix(purl, "pkg:")
	if _, after, ok := strings.Cut(s, "/"); ok {
		s = after
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
