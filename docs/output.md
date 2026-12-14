# Output

What the CLI prints, how warnings are grouped, and the JSON verdict CI can act
on.

`ossprey scan` prints `No malware found` on success, or `No malware found in
<scanned> of <total> packages` when the platform did not check everything it
was sent (see [`unscanned`](#machine-readable-verdict---report)). On a malware
verdict it draws an alert box naming every malicious package, followed by one
`Error: WARNING: <pkg>:<ver> contains malware. Remediate this immediately` line
per finding, so anything that greps the old one-line form keeps working. The
forwarders and shims print the same box to stderr before their
`ossprey: blocked ...` line; a clean check prints one verdict line, and
otherwise they print nothing unless a platform error occurs (see
[forwarder output](forwarder.md#shell-aliases--drop-the-ossprey-prefix-in-your-terminal)).

A package too large for the platform to verify is named in a `Warning:
<pkg>:<ver> (<ecosystem>) is too large for Ossprey to verify and was not checked
for malware` line (`ossprey: warning: ...` from the forwarders) and does not
fail the run. It never gets the malware box, and the clean line never counts
it as checked. That is the default `warn` policy; `--on-too-large` or
`OSSPREY_ON_TOO_LARGE` can make it `block` (an `Error: WARNING:` line each,
then exit `2`, see [exit codes](cli-reference.md#exit-codes-and-severity); the
forwarders refuse the install with an `ossprey: blocked ...: a package Ossprey
could not verify was not installed` line) or `allow` (treated as unchecked), see
[too large to verify](cli-reference.md#packages-too-large-to-verify).

A package the platform failed to analyse follows the same policy, on a `<pkg>:<ver>
(<ecosystem>) could not be analysed by Ossprey and was not checked for malware:
<reason>` line (see
[packages the platform could not analyse](cli-reference.md#packages-the-platform-could-not-analyse)).

```text
┌──────────────────────────────────────────────────────────────────────┐
│                                                                      │
│    ███╗   ███╗ █████╗ ██╗     ██╗    ██╗ █████╗ ██████╗ ███████╗     │
│    ████╗ ████║██╔══██╗██║     ██║    ██║██╔══██╗██╔══██╗██╔════╝     │
│    ██╔████╔██║███████║██║     ██║ █╗ ██║███████║██████╔╝█████╗       │
│    ██║╚██╔╝██║██╔══██║██║     ██║███╗██║██╔══██║██╔══██╗██╔══╝       │
│    ██║ ╚═╝ ██║██║  ██║███████╗╚███╔███╔╝██║  ██║██║  ██║███████╗     │
│    ╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝     │
│                                                                      │
│    Ossprey found 2 malicious packages.                               │
│                                                                      │
│    PACKAGE                    VERSION      ECOSYSTEM                 │
│    ───────────────────────────────────────────────────────────────   │
│    requests                   2.31.0       pypi                      │
│    left-pad                   1.3.0        npm                       │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
Error: WARNING: requests:2.31.0 contains malware. Remediate this immediately
Error: WARNING: left-pad:1.3.0 contains malware. Remediate this immediately
```

The box is 72 columns wide and always renders in plain text; colour is added
only where it will display. `NO_COLOR` or `TERM=dumb` turns colour off
everywhere. `FORCE_COLOR=1` (or `CLICOLOR_FORCE=1`) turns it on even when
output is piped. Otherwise colour is used on an interactive terminal and in CI
log viewers that render ANSI (GitHub Actions, GitLab, Azure DevOps,
Buildkite). Truecolor terminals (`COLORTERM=truecolor`) get a red-to-orange
gradient on the lettering; others get bold red. The `Error: WARNING:` lines
are red under every colour profile.

Pass `-o sbom.json` to also write the full OSSBOM JSON (components +
vulnerabilities) to disk, or `--local` to emit it to stdout instead of
calling the API.

## Warnings

Some dependencies cannot be resolved, and some manifests cannot be read. None
of that fails the scan — it is reported and the scan continues. Warnings go to
**stderr** (stdout belongs to `--local` and `-o`), and they are printed before
the verdict so the verdict is the last thing on screen.

Repeated warnings of the same kind arrive as one counted line rather than one
line per package:

```text
ossprey: 4 packages not on the public registry; left unversioned
ossprey: 2 packages could not be resolved (registry unreachable); left unversioned
ossprey: uv: could not resolve /repo (the build backend returned an error)
ossprey: npm: could not resolve 3 manifests
```

The two registry lines are deliberately separate. A private or internal package
answering 404 is expected; an unreachable registry means the scan resolved
almost nothing, and folding the two into one count would hide that.

Set `OSSPREY_VERBOSE=1` (or pass `-v` to `scan`) to list the individual packages
and manifests, along with the full output of any resolver that failed. That
output is quoted behind a gutter so a tool's own `error:` lines are never
mistaken for Ossprey's:

```text
ossprey: 4 packages not on the public registry; left unversioned
ossprey:   npm/@acme/dev-utils (404)
ossprey:   npm/@acme/flyui (404)
ossprey: uv: could not resolve /repo (the build backend returned an error)
ossprey: | error: The build backend returned an error
ossprey: |   Caused by: Call to `setuptools.build_meta:__legacy__.build_wheel` failed
ossprey: (end of uv output)
```

`OSSPREY_VERBOSE` works on every path, including the forwarders and shims,
which parse no flags of their own. Without it the forwarders print no
collected warnings. A clean check prints one verdict line (`ossprey: no
malware found in 65 packages (1 requested + 64 dependencies), forwarding to
npm`), and an install that was not checked prints nothing. A malware block
still gets the full report, and platform errors are still shown, as is the
one-line warning when a named install's dependencies could not be resolved
and only the named packages were checked.

A package left unversioned is still submitted and still checked against what
the registry knows; one dropped by a forwarder (`skipping its check`) is not
checked at all. The wording differs for that reason.

## Machine-readable verdict (`--report`)

`--report report.json` writes the verdict and the malicious packages to a file,
for CI that needs to do something with them — fail a check, open an issue,
comment on a pull request. `scan` and `check` both take it.

```sh
ossprey scan . --report report.json
```

```json
{
  "verdict": "malware",
  "project": "my-service",
  "path": "/home/me/my-service",
  "components": 412,
  "unscanned": 2,
  "findings": [
    {
      "purl": "pkg:npm/@acme/logger@1.4.2",
      "ecosystem": "npm",
      "name": "@acme/logger",
      "version": "1.4.2",
      "id": "OSSPREY-2026-0031",
      "type": "Malware",
      "description": "Exfiltrates environment variables on postinstall.",
      "reference": "https://dashboard.ossprey.com/..."
    }
  ]
}
```

`verdict` is one of:

| Verdict   | Exit code | Meaning |
|-----------|-----------|---------|
| `clean`   | 0         | Scanned, nothing flagged. Check `unscanned` for how much was covered. |
| `malware` | 1         | `findings` lists every flagged package. |
| `unverified` | 0      | No malware was flagged, but `too_large` lists packages over the platform's size limit, or `analysis_failed` packages the platform failed to analyse, which could not be checked. The default (`warn`) and `allow` policies: nothing failed, but nobody checked those packages. **Not clean.** |
| `too_large` | 2       | The same as `unverified` with `too_large` filled, under the opt-in `block` policy: the run fails, because a package can be padded past the limit on purpose. **Not clean.** |
| `analysis_failed` | 2 | The same as `unverified` with only `analysis_failed` filled, under the opt-in `block` policy: the run fails. A consumer that does not know this verdict should fail on it as on `too_large`. **Not clean.** |
| `skipped` | 0         | **Nothing was checked**: either your quota was exhausted or the SBOM held nothing this platform scans. `skipped.message` and `skipped.reset_at` say why and until when, and when Rust crates are not included in your plan, the message says Rust (crates.io) scanning is available on Teams and Enterprise plans. Do not read this as "clean". |

`unscanned` is how many of `components` the platform did not check: packages in
an ecosystem it does not scan, packages it only matched against known
advisories, and packages the registry did not have. It is
omitted when zero. On a `clean` verdict its absence means full coverage; on a
`malware` verdict it does only when `too_large` and `analysis_failed` are absent
too, since neither is counted in `unscanned`. On a `skipped` verdict nothing was checked at all, so read the verdict
rather than this field.

A `clean` verdict with a non-zero `unscanned` means nothing was flagged in the
part that was scanned, and the summary line says so: `No malware found in 410 of
412 packages`.

`too_large` lists every package the platform would not download or unpack
because it is over the size limit, each with `purl`, `ecosystem`, `name`,
`version` and `type` (`TOO_LARGE`). It is filled under every policy and omitted
when empty. Malware wins the verdict when both are present, so on a `malware`
verdict check `too_large` too.
These packages are not counted in `unscanned`: an unscanned package is one the
platform does not cover, while a too-large one is a failure to verify.

`analysis_failed` lists every package the platform tried and failed to analyse
while the rest of the scan completed, with the same keys plus `description`
(the reason, worded for a person) and `reason` (a code such as `timed_out`,
`worker_failed`, `registry_unavailable`, `dead_lettered`,
`integrity_check_failed` or `result_not_recorded`; new codes may appear). The
one exception to "tried" is reason `read_only`: the service refused to start a
scan for a [read-only member](cli-reference.md#read-only-members) because
Ossprey has no result for the package yet, so no analysis was attempted. It is
filled under every policy, omitted when empty, and never repeats a package
already in `too_large`. Under `block` the verdict is `too_large` when both
arrays are filled, so read both.

`findings` is always present, empty on a clean scan, so
`jq '.findings | length'` works either way. The file is written before the
process exits non-zero, so it is there on exactly the runs you care about.

`--report` is refused alongside `--passive` (and `--monitor`, which implies it):
a passive scan submits without fetching findings, so a report file would claim a
verdict nobody checked. Passive mode coming from the *environment* only warns
and skips the report, because `OSSPREY_PASSIVE` and `OSSPREY_CI_CACHE_SCAN_ONLY`
are set in pipelines that also pass `--report`, and an upgrade must not start
failing their builds.

No file is written when the run never reaches a verdict: `--local`, and the
`--skip-ci` mode above. A consumer should treat a
missing report as "this scan produced no verdict", never as clean.

`--report` never writes to stdout, and it is rejected alongside `--local`:
`--local` owns stdout for the OSSBOM and exits before any verdict exists.

---

[← Back to the docs index](README.md)
