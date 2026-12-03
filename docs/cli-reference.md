# CLI reference

Every command, flag and credential the CLI understands.

| Command | What it does |
|---------|--------------|
| [`ossprey init [path]`](init.md) | Set up a project: log in, create an API key, scan with it. |
| [`ossprey scan [path]`](#scan) | Catalogue a directory, submit the OSSBOM, fail on malware. `path` defaults to `.`. With [`--image <ref>`](#scanning-a-container-image), a container image instead. |
| [`ossprey check -e <pypi\|npm\|cargo\|github> <pkg>...`](#check--scan-named-packages) | Check packages, or a GitHub repo at a commit, by name, no project needed. |
| [`ossprey npm\|npx\|pnpm\|yarn\|bun\|bunx\|pip\|pip3\|poetry\|uv\|uvx ...`](forwarder.md) | Check, then run the real package manager. Blocks the install on malware. |
| [`ossprey git clone\|pull ...`](git.md) | Check a public GitHub repo, then run git. Blocks on malware. |
| [`ossprey brew install ...`](brew.md) | Check a formula's GitHub source repos, then run brew. Blocks on malware. |
| [`ossprey shim install`](shims.md) | Put shims on `PATH` so installs are checked without the `ossprey` prefix. |
| [`ossprey precommit`](precommit.md) | Git pre-commit hook: block commits that stage known-malicious packages. |
| [`ossprey trust list\|add\|remove`](trust.md) | Manage trusted registries and npm scopes, whose packages are neither checked nor sent. |
| [`ossprey login`](#authentication) | Browser login via Auth0. Stores tokens locally. |
| [`ossprey whoami`](#authentication) | Show who the stored login belongs to. |
| [`ossprey logout`](#authentication) | Remove the stored login. |
| [`ossprey update`](install.md#updating) | Replace the binary with a newer release. |
| `ossprey completion <shell>` | Print a completion script for bash, zsh, fish or PowerShell. |
| `ossprey --version` | Print the CLI version. |

To have the forwarders run without typing `ossprey` every time, see
[how to make Ossprey scan on all package manager commands](forwarder.md#shell-aliases--drop-the-ossprey-prefix-in-your-terminal).

## Exit codes and severity

- `0` — no malware found, a finding below the failing floor, `--local` dump, or
  scan skipped by the API (e.g. quota exhausted)
- `1` — malware found, and nothing else
- `2` — the scan itself failed (bad path, catalog error, API/network error,
  missing key, bad flag), a package was too large for the platform to verify
  or its analysis failed (only under the opt-in `block` policy, below), or
  ossprey crashed

Only malware fails a run by default. A package that could not be checked
(too large to verify or not analysed here, or unavailable to the
[pre-commit hook](precommit.md)) is a warning unless you opt into blocking it,
and malware exits `1` under every policy.

### Packages too large to verify

The platform decides which packages are too large to download and analyse
and reports them; the CLI never measures a package itself. What happens next
is your choice, set with `--on-too-large` on `scan`, `check` and `init`, or
`OSSPREY_ON_TOO_LARGE` everywhere (the only way to reach the forwarders, the
shims and the git and brew wrappers, which parse no flags). The flag wins over
the variable.

| Value | Effect |
|-------|--------|
| `warn` (default) | Print `<pkg>:<ver> (<ecosystem>) is too large for Ossprey to verify and was not checked for malware` as a warning and carry on; the exit follows the rest of the verdict. |
| `block` | Fail the run with exit `2`, or refuse the install. Each package gets the same line as an `Error: WARNING:` line. |
| `allow` | Treat the package as unchecked, like one in an unsupported ecosystem. Nothing is printed unless `OSSPREY_VERBOSE=1`. |

Warn is the default, so that only malware blocks out of the box. Turn on
`block` if you want such a package to fail closed: padding a package past the
size limit is a way to dodge the check, and under `warn` or `allow` it is
installed without a malware check. Under every value the `No malware found in <n> of <total> packages` line
leaves the package out of its count, and when malware is found in the same run
the exit is `1`. Any other value is an error (exit `2`): before anything is
scanned for `scan`, `check` and `init`, and for the forwarders and the git and
brew wrappers only on a command they check, before it runs. A command they
pass through untouched (`npm run build`, `git status`, `brew list`) never reads
the value, so a typo cannot break it. Passive mode reads no value from the
environment, since it gates nothing.

#### Packages the platform could not analyse

The platform can also fail to analyse one package while the rest of the scan
completes: the analysis timed out, its worker failed, or the registry was
unavailable. Such a package was not checked, and the same policy decides what
happens to it, with the platform's reason on its line: `<pkg>:<ver>
(<ecosystem>) could not be analysed by Ossprey and was not checked for malware:
<reason>`. Under `warn`, the default, that is a warning, under `block` the run fails with
exit `2` or the install is refused, and under `allow` it is treated as
unchecked. Malware in the same run still exits `1`.

A finding below the failing floor is reported as a `Note:` line and does not
fail the scan. The default floor is `Info`, the bottom of the scale, so nothing
is below it and every graded finding fails until an account raises its floor. A
finding the API could not grade fails at every floor.

`--fail-on <level>` overrides the account's floor for one run, in either
direction.

Exit `0` covers both "clean" and "skipped" (nothing was checked), so if CI
needs to tell those apart, write a
[`--report` file](output.md#machine-readable-verdict---report): it exists, with
a `verdict`, only when the scan actually reached one.

## Environment variables

| Variable | Equivalent flag | Effect |
| -------- | --------------- | ------ |
| `OSSPREY_API_KEY` | `--api-key` | API key. A stored `ossprey login` still wins. |
| `API_KEY` | — | Legacy spelling of the above, lowest precedence. |
| `OSSPREY_API_URL` | `--url` | Override the API URL. |
| `OSSPREY_VERBOSE=1` | `-v` | Explain every warning, including a failed resolver's output. On the forwarders and shims, which parse no flags, it also turns on everything they print besides a malware block, a platform error or the one-line clean verdict: warnings, scan narration and informational findings. |
| `OSSPREY_SKIP_CI=1` | `--skip-ci` | Kill switch: no scan runs at all. |
| `OSSPREY_PASSIVE=1` | `--passive` | Observe-only: submit, never block or fail. |
| `OSSPREY_MONITOR_ID` | `--monitor` | Submit through a monitor id. Implies passive. |
| `OSSPREY_SCAN_TIMEOUT` | `--timeout` | Cap the whole catalogue; emit what resolved. |
| `OSSPREY_SCAN_DEPTH` | `--depth` | How many directory levels a project scan reads; `0` is the whole tree. Also the only way to change a [forwarder's](forwarder.md#what-is-checked) depth, which defaults to `1` unless the install reaches below the directory (a workspace root, a dependency named by local path); a requirements-file install ignores it. |
| `OSSPREY_ON_TOO_LARGE` | `--on-too-large` | `warn` (default), `block` or `allow`: what a package the platform reports as too large to verify, or could not analyse, does. See [above](#packages-too-large-to-verify). |
| `OSSPREY_RESOLVE_TIMEOUT` | — | Cap one uv/npm resolver invocation (default `2m`). |
| `OSSPREY_VERDICT_TIMEOUT` | — | How long to wait for the API's verdict after submitting (default `15m`). On expiry the scan keeps running server-side; the error names the scan id and its result appears in the dashboard. |
| `OSSPREY_SCAN_CONCURRENCY` | — | How many catalogers run at once (default `8`). |
| `OSSPREY_RESOLVE_LATEST=0` | `--no-version-lookup` | Don't resolve unpinned versions from the registry. |
| `OSSPREY_CONFIG_DIR` | — | Where the stored login and `trust.json` live. |
| `OSSPREY_TRUSTED_REGISTRIES` | `trust add --registry` | Extra [trusted registry](trust.md) URL prefixes, comma-separated. |
| `OSSPREY_TRUSTED_NPM_SCOPES` | `trust add --npm-scope` | Extra [trusted npm scopes](trust.md), comma-separated. |
| `OSSPREY_SHIM_DIR` | `--dir` | Where [shims](shims.md) are written. |
| `OSSPREY_SHIM_BYPASS=1` | — | Skip the check for one shimmed command. |
| `OSSPREY_PRECOMMIT_TIMEOUT` | — | Budget for the [pre-commit](precommit.md) lookup (default `10s`). |
| `OSSPREY_ON_UNAVAILABLE` | `precommit --on-unavailable` | `warn` (default), `block` or `allow`: what the [pre-commit hook](precommit.md) does with a package the lookup could not check. A known-malicious package always blocks, whatever this says. |
| `OSSPREY_CI_CACHE_SCAN_ONLY=1` | `--ci-cache-scan-only` | The original spelling of `--passive`; still works. |

## `scan`

```
ossprey scan [path] [flags]
ossprey scan --image <ref> [flags]
```

`path` defaults to the current directory.

| Flag | Description |
|------|-------------|
| `-o, --output <file>` | Write the OSSBOM JSON to `<file>` (in addition to running the scan). |
| `-v, --verbose` | List every warned package and manifest, and the full output of any resolver that failed. Also settable as `OSSPREY_VERBOSE=1`, which works on the forwarders and shims too. |
| `--local` | Catalogue only. Dump the OSSBOM to stdout and exit — no API submission, no malware verdict. |
| `--no-version-lookup` | Don't query the registry to resolve unpinned dependencies; leave them versionless. |
| `--depth <n>` | Read only `<n>` directory levels: `1` is the scanned directory's own files, `2` adds its immediate subdirectories. `0` (the default) reads the whole tree. So does a value over 256. Also settable as `OSSPREY_SCAN_DEPTH`; a typed `--depth 0` overrides it. |
| `--timeout <dur>` | Give up cataloguing after this long and emit whatever resolved (or `OSSPREY_SCAN_TIMEOUT`). Off by default. |
| `--image <ref>` | Scan a container image instead of a directory: a registry reference, a local image, an archive or an OCI layout. Cannot be combined with `path` or `--depth`. See [below](#scanning-a-container-image). |
| `--image-source <src>` | Where `--image` is read from: `registry`, `docker`, `podman`, `archive` or `oci-dir`. Detected when omitted. |
| `--image-platform <os/arch>` | Which image of a multi-arch `--image` to scan, such as `linux/arm64`. When omitted, a registry image defaults to `linux` on the host's CPU architecture (`linux/amd64` on a Windows or macOS amd64 host, so name `windows/amd64` to scan a Windows image), and a Docker or Podman image to whatever the daemon picks. Only for a registry or daemon image: it is refused for an archive or OCI layout, which hold the image they hold. |
| `--url <url>` | Override the Ossprey API URL (default `https://api.ossprey.com`). |
| `--api-key <key>` | Provide the API key on the command line instead of an env var. |
| `--fail-on <level>` | Fail on findings at or above `<level>` (`Info`, `Low`, `Medium`, `High`, `Critical`), overriding the account's floor for this run. |
| `--on-too-large <block\|warn\|allow>` | What a package too large to verify, or one the platform could not analyse, does (see [above](#packages-too-large-to-verify)); overrides `OSSPREY_ON_TOO_LARGE`. Default `warn`. |
| `--dry-run-safe` | Skip the API; report an empty vulnerability list. |
| `--dry-run-malicious` | Skip the API; inject a test finding against the first component. |
| `--skip-ci` | Skip the Ossprey scan entirely and exit 0. Also settable as `OSSPREY_SKIP_CI=1`. |
| `--passive` | Submit the scan for the dashboard and return immediately, without waiting for a verdict. Always exits 0, even if the submission fails. Also settable as `OSSPREY_PASSIVE=1`. |
| `--monitor <id>` | Submit passively through a monitor's id, needing no login and no API key. Implies `--passive`. Also settable as `OSSPREY_MONITOR_ID`. |

### Scanning a container image

```
ossprey scan --image ghcr.io/acme/api:1.4.2                 # pulled from its registry
ossprey scan --image api:dev --image-source docker          # from the Docker daemon
ossprey scan --image api.tar --image-source archive         # docker save or OCI tarball
ossprey scan --image ./api-oci --image-source oci-dir       # OCI image layout directory
```

The image's filesystem is read layer by layer and catalogued for what is
installed in it:

- Python packages installed in `site-packages` or `dist-packages` (their
  `.dist-info` or `.egg-info` metadata).
- npm packages installed in any `node_modules`, the global ones included.
- Rust crates compiled into binaries built with
  [`cargo auditable`](https://github.com/rust-secure-code/cargo-auditable).
  A crate recorded as coming from git or a registry other than crates.io is
  left out with a warning, since the binary does not record where.
- Packages pinned by lockfiles the image carries (`package-lock.json`,
  `yarn.lock`, `poetry.lock`, `uv.lock`, pinned `requirements*.txt`,
  `Cargo.lock`), except a lockfile inside an installed package, which
  describes that package's own development, not the image.

Operating-system packages (apk, dpkg, rpm) are not catalogued: the scan
covers the same ecosystems as a directory scan. The image's own application
(a `package.json` or `pyproject.toml` outside an install directory) is left
out, as a project's own manifest is from a directory scan. Nothing in the
image is run, and no package manager is called: a versionless entry is left
out rather than resolved to the latest release.

Without `--image-source`, a path that exists on disk is read as an archive
(a file) or an OCI layout (a directory). Anything else is looked up in the
Docker daemon, then Podman, then pulled from its registry; the daemon pulls
an image it does not have yet. Name the source to skip that search.

`--timeout` stops the scan waiting for an archive or OCI layout that is
still loading, and the scan fails, but the load itself cannot be
interrupted. Its temporary files under `ossprey-image-*` in the system temp
directory are removed at the deadline and again when the load ends. On
Windows a file the load still holds open cannot be removed at the deadline,
so if the CLI exits first that file is left for the system's temp cleanup.

[Trusted sources](trust.md) apply, more narrowly than on a directory: an
npm scope still counts, but a registry counts only for a package that every
lockfile in the image records from it and that is not also installed (an
installed copy records no source), and never for a crate, since the image's
cargo configuration is not read.

Registry credentials come from `~/.docker/config.json` and the credential
helpers it names, as `docker login` leaves them. For an airgapped machine,
`docker save` (or `skopeo copy … oci-archive:…`) the image where the
registry is reachable and scan the tarball with `--image-source archive`,
which needs no network until the OSSBOM is submitted.

The OSSBOM has the same shape as a directory scan's: `env.path` holds the
image reference as typed, each component's `location` its path inside the
image, and its `metadata.layers` the digests of the layers its files came
from. Exit codes are the same too: `0` clean, `1` malware, `2` when the image
cannot be read or the scan errors. Pulling and unpacking a large image takes
a while; `-v` prints which source supplied the image and its digest.

## `check` — scan named packages

Scan one or more packages by name without a project on disk:

```
ossprey check --eco-system <pypi|npm|cargo|github> <name[@version]>...
```

```sh
ossprey check -e pypi requests@2.31.0
ossprey check -e npm lodash@4.17.21 react@18.2.0
ossprey check -e cargo serde@1.0.228
ossprey check -e github trufflesecurity/trufflehog@v3.100.1
```

When a version is omitted, the latest published version is resolved from the
registry (PyPI, npm, or crates.io, where it is the latest stable release) and
checked. `name@version` is accepted for every ecosystem, and pip's
`name==version` form for PyPI only.

A crate's version must name one release, as `serde@1.0.228` or
`serde@=1.0.228`. Cargo reads `1.0` and `^1.0` as ranges, so `check` refuses
them with an error rather than guess which release you meant: give the exact
release, or leave the version off to check the latest one. See
[supported ecosystems](ecosystems.md) for the plans that include Rust.

A crate is looked up on crates.io with or without a version, and checked under
the name crates.io gives it, since crates.io reads `Serde_JSON` and
`serde-json` as `serde_json`. When crates.io cannot be reached, `check` exits
with an error rather than check a spelling it could not confirm. A pinned crate
that crates.io no longer has, such as one it removed, is checked as typed.

`-e github` checks a public GitHub repository itself (its code, not its
dependencies) at one commit: `owner/repo@<sha|tag|branch>`. The ref is
required and is resolved to a commit through the GitHub API, without a token,
and `check` prints the commit when you gave a tag or branch. Unlike
[`ossprey git`](git.md), it fails closed: a private or unknown repository, a
ref GitHub cannot resolve, or a GitHub outage is an error (exit `2`). For CI,
pin the full commit sha and read `--report`: a repository the platform did not
check exits `0` with `unscanned` set, as other ecosystems do.

| Flag | Description |
|------|-------------|
| `-e, --eco-system <pypi\|npm\|cargo\|github>` | Package ecosystem (required). |
| `--url <url>` | Override the Ossprey API URL. |
| `--api-key <key>` | API key (or env var). |
| `--on-too-large <block\|warn\|allow>` | What a package too large to verify, or one the platform could not analyse, does; overrides `OSSPREY_ON_TOO_LARGE`. Default `warn`. |
| `--dry-run-safe` | Skip the API; report an empty vulnerability list. |
| `--dry-run-malicious` | Skip the API; inject a test finding against the first package. |

Exit codes match `scan`: `1` on a malware verdict, `2` on error or a package
too large to verify or not analysed (only under `block`), `0` otherwise
(an `Info` finding is reported but does not fail).

`check` ignores [trusted sources](trust.md): a package you name is checked.

## Authentication

Two ways to authenticate:

**Browser login (interactive use).** Run `ossprey login` once — it opens your
browser, you confirm a one-time code, and the CLI stores the resulting Auth0
tokens locally (`~/.config/ossprey/credentials.json` on Linux, or the
platform's user config dir; override with `OSSPREY_CONFIG_DIR`). Scans then
authenticate automatically and tokens refresh silently. `ossprey whoami`
shows the current login; `ossprey logout` removes it.

**Single sign-on.** If your company signs in to Ossprey through its own
identity provider, such as Okta, use the same `ossprey login`. On the sign-in
page enter your work email, and Ossprey sends you to your company's sign-in;
the CLI never sees that password. If the login is refused, the CLI prints the
reason the sign-in service gave. When your company removes your Ossprey access
the stored login stops refreshing and `ossprey login` is refused, so ask your
company's Ossprey admin.

**API key (CI / non-interactive use).** Get a key at
[dashboard.ossprey.com](https://dashboard.ossprey.com) and provide it via
flag or env var.

Credentials are resolved in order:

1. `--api-key` flag (an explicit per-invocation choice)
2. the stored `ossprey login` session (JWT)
3. `OSSPREY_API_KEY` env var
4. `API_KEY` env var

A logged-in session therefore wins over API keys exported in the shell; drop
the login with `ossprey logout` (or pass `--api-key`) to force key auth. The
credential also picks the API surface: JWTs call the `/dashboard/v1` routes,
API keys the `/public/v1` routes — same endpoints, same behaviour.

`--local`, `--dry-run-safe` and `--dry-run-malicious` don't talk to the API
and don't need credentials.

`ossprey login` targets the production Ossprey tenant by default; point it at
another environment with `--auth0-domain`, `--client-id` and `--audience`
flags or the matching `OSSPREY_AUTH0_DOMAIN` / `OSSPREY_AUTH0_CLIENT_ID` /
`OSSPREY_AUTH0_AUDIENCE` env vars. For the QA environment:

```sh
ossprey login \
  --auth0-domain auth.qa.ossprey.com \
  --client-id oT9sXzeqPTyZnRDzpgQ3YjUfd11Xj0Mh \
  --audience https://api.qa.ossprey.com
ossprey scan . --url https://api.qa.ossprey.com
```

The Auth0 application behind the client ID must be a **Native** app with the
**Device Code** and **Refresh Token** grants enabled, and the API must have
**Allow Offline Access** on.

---

[← Back to the docs index](README.md)
