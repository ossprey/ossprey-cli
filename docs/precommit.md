# Pre-commit hook — block known malware at commit time

Block a commit that adds a known-malicious package, before it reaches CI.

`ossprey precommit` checks the dependencies a commit **adds or version-bumps**
(staged changes to `package.json`, `Cargo.toml`, lockfiles,
`requirements.txt`, `pyproject.toml` and friends) against Ossprey's database of already-confirmed
malware. It runs no new scans: parsing the staged diff is local and typically
takes well under 100 ms, plus one small HTTP request (per 100 packages) for
the lookup. A clean
commit prints nothing at all; a commit that touches no dependency manifest
never calls the API.

It needs an API key via `OSSPREY_API_KEY` (or a stored `ossprey login`
session). Without one it warns and lets the commit through.

**Via the [pre-commit framework](https://pre-commit.com)**, in your
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/ossprey/ossprey-cli
    rev: v0.11.1  # pin the latest release — or run `pre-commit autoupdate`
                  # to resolve it (the hook first shipped in v0.11.0)
    hooks:
      - id: ossprey
```

`id: ossprey` builds the CLI from source, which needs a Go toolchain. If
`ossprey` is already installed on your `PATH`, use `id: ossprey-system`
instead — no Go required.

**Or as a plain git hook**, no framework needed:

```sh
cd your-repo
ossprey precommit install
```

| Command | What it does |
|---------|--------------|
| `ossprey precommit` | Run the check itself (this is what the hook invokes) |
| `ossprey precommit install` | Write `.git/hooks/pre-commit` in the current repo (respects `core.hooksPath`) |
| `ossprey precommit status` | Show whether the hook is installed in this repo |
| `ossprey precommit uninstall` | Remove the hook — only if ossprey wrote it |

Re-running `install` refreshes an existing ossprey hook in place. A
pre-commit hook that ossprey did **not** write is never overwritten or
removed: chain `ossprey precommit` into it yourself, or let the pre-commit
framework manage both.

**How it behaves**

- **It fails open.** No API key, network outage, API error, git trouble — every
  failure mode short of a confirmed malware hit prints a one-line warning and
  lets the commit through (exit `0`). Exit `1` means exactly one thing: a
  staged package is known-malicious. A hook that can break `git commit` gets
  ripped out, so this one can't. The lookup gets a 10s budget (enough to cover
  the API's cold start) and fails open past it — override with
  `OSSPREY_PRECOMMIT_TIMEOUT` (a Go duration like `15s`). A package the
  lookup answers but could not check is warned about the same way unless you
  opt in to blocking, below. When Ossprey refuses the lookup (an expired login,
  a role that does not allow it, or access your team removed), the warning
  says the commit was not checked and gives the reason, so a refusal never
  reads as a clean commit.
- **A package the lookup could not check is not clean.** When Ossprey's
  known-malware data cannot be read for some packages while the rest of the
  request is answered, those packages come back as not checked, each with the
  reason. What happens next is set with `--on-unavailable` on
  `ossprey precommit`, or `OSSPREY_ON_UNAVAILABLE` (the flag wins):

  | Value | Effect |
  |-------|--------|
  | `warn` (default) | Print `<pkg>@<ver> (<ecosystem>, from <file>) was not checked for malware: <reason>` as a warning and let the commit through, as the hook does for other outages. |
  | `block` | Block the commit with exit `2`, naming each package the same way. Retrying usually clears it. |
  | `allow` | Let the commit through; the packages are named only with `-v`. |

  The setting covers only packages that could not be checked. A
  known-malicious package always blocks the commit with exit `1`, whatever
  the setting, including when packages that were not checked come back in
  the same answer; those are named beside it under every value, `allow`
  included. An unreadable value is named and treated as `block`,
  since a typo must not quietly turn a chosen gate off. It is read only when a package comes back not
  checked, so a typo never touches any other commit.
- **Bypass when you must.** `git commit --no-verify` skips the hook for a
  single commit, at your own risk.
- **It only touches its own files.** `uninstall` deletes the hook only when it
  carries the ossprey marker.

## What is not checked

- **Unpinned ranges.** Only pinned versions are looked up. A manifest change
  like `"left-pad": "^1.3.0"` with no lockfile staged alongside it is skipped —
  resolving "latest" at commit time could block you over a version you'll never
  install. Pin the version or commit a lockfile — a lockfile also gives the
  hook the full transitive tree, where a bare manifest yields direct
  dependencies only.
- **Packages from [trusted sources](trust.md).** They are left out of the
  lookup; `-v` reports how many.
- **Crates from git or a private registry.** A `Cargo.lock` crate that Cargo
  fetches from anywhere but crates.io is not the crates.io crate of that name,
  so it is left out of the lookup; `-v` reports how many.
- **Pins inherited from a workspace root other than the nearest
  `[workspace]` above the crate.** Cargo takes a crate's `{ workspace = true }`
  pins from the root it names with `package.workspace`, or from one further up
  when the nearest root excludes it, while the hook reads them from the nearest
  `[workspace]` above the crate. A pin there under the same name is looked up
  in place of the one Cargo uses, a range there is not looked up (see
  unpinned ranges above), and a dependency that root does not declare is
  skipped with a warning.
- **A vendored crate's own `Cargo.lock`.** A crate `cargo vendor` copies
  keeps the `Cargo.lock` its author published, which your build never reads,
  so it is not looked up when your project's `Cargo.lock` pins that crate at
  its vendored checksum, the crate's `Cargo.toml` declares no `[workspace]`,
  and your project's `.cargo/config.toml`, staged or committed, replaces
  crates.io with the directory the crate sits in; a
  `vendor/` change staged without its `Cargo.lock` is still checked in full.
- **Rust crates on plans without Rust scanning.** Staged crates are not looked
  up; [supported ecosystems](ecosystems.md) says which plans include Rust.
- **Packages already committed.** The hook diffs the staged manifests against
  `HEAD`, so it only sees what this commit introduces. Auditing what's already
  in the tree is `ossprey scan`'s job.

---

[← Back to the docs index](README.md)
