---
name: upstream-sync
description: Update this fork from upstream grahamgilbert/crypt. Use when updating the fork from upstream, pulling in a new upstream release or feature, resolving a sync conflict, or cutting a release after a sync. Covers what the fork changes, which files are fork-only, the update procedure, how an upstream change is ported when a merge does not apply, and how a release is cut.
---

# Updating the fork from upstream

This repository is a fork of `grahamgilbert/crypt`. This skill is everything
needed to bring an upstream release or feature into it and to release the
result. Read it through once before starting.

## Caution first

Crypt escrows FileVault recovery keys. A key that is generated and never
escrowed, or a key that the client can no longer read, locks someone out of
their disk. So:

- A change to escrow behaviour (when a key is generated, where it is stored,
  who may read it, when it is sent, validated or rotated) gets its own pull
  request, its own review and its own tests. Never fold one into a sync.
- Never run `auth-mechs install`, or install the package, on a Mac that is in
  use. Both change the login path through the authorization database.
- Nothing is ever pushed to, or opened on, the upstream repository: no
  branch, no tag, no pull request, no issue. The helper sets the `upstream`
  remote's push address to one git cannot push to.

## What the fork changes, and why

- **A Swift port.** Upstream's client is a Go program, `checkin`, built with
  Bazel. The fork replaces it with Swift: `Sources/CryptCore` holds the
  keychain, preference, FileVault and escrow logic and is compiled into both
  the authorization plugin and the client, so that logic exists once.
- **One managed app with one executable.** The package installs
  `/Applications/Utilities/Managed Encryption Escrow.app`. Its one executable,
  `Contents/MacOS/managedencryptionescrow` (lowercase), is the scheduled escrow
  run, the command line client, the window and the window's privileged helper;
  its arguments choose the role. One executable is one identity to sign and
  one entry in the Keychain access list.
- **No `/Library/Crypt/checkin`.** The package installs nothing under
  `/Library/Crypt`, and an upgrade removes the `checkin` an earlier build left.
- **No symlinks, and `PATH` from `/etc/paths.d`.** Nothing links to the
  executable. `/etc/paths.d/crypt` holds the app's `Contents/MacOS` folder, so
  `managedencryptionescrow <subcommand>` runs the real binary.
- **The authorization plugin is upstream's.** It stays
  `/Library/Security/SecurityAgentPlugins/Crypt.bundle`, because the macOS
  authorization database names the plugin and its mechanisms. Bundle
  identifiers, launchd labels (`com.grahamgilbert.crypt`,
  `com.grahamgilbert.crypt.helper`) and the package identifier
  (`com.grahamgilbert.Crypt`) are unchanged as well, so an upgrade from
  upstream's package lands on the same receipt.
- **Versions by date.** Fork releases are `YYYY.MM.DD.HHMM`. Each one also
  names the upstream release it is based on.

## Fork-only paths and upstream paths

Fork-only. Fork behaviour belongs here; upstream never touches these, so they
never conflict:

| Path | What it is |
| --- | --- |
| `Sources/CryptCore/` | Keychain, preferences, FileVault, escrow, server client |
| `Sources/checkin/`, `Sources/checkin-entry/` | The command line: subcommands and exit codes |
| `Tests/` | Tests for the above |
| `Package.swift`, `Package.resolved` | The SwiftPM package |
| `ManagedEncryptionEscrow/` | The app: window, helper, its tests and its Makefile |
| `Package/build-unsigned-pkg.sh` | The build a release uses |
| `Package/check-layout.sh` | Layout checks and the dry run of the install scripts |
| `Package/paths.d/crypt` | The `/etc/paths.d/crypt` file |
| `Package/com.grahamgilbert.crypt.helper.plist` | The helper's LaunchDaemon |
| `.github/workflows/ci.yml`, `release.yml`, `managed-encryption-escrow.yml` | The fork's workflows |
| `.agents/`, `.claude/skills/`, `AGENTS.md` | This skill, the upstream record and the agent notes |

Upstream paths. Everything else: `Crypt/` and `Crypt.xcodeproj/` (the
authorization plugin), `Core.swift`, `Package/` apart from the files above,
`Makefile`, `luggage/`, `README.md`, `CHANGELOG.md`, the example profiles.

The rule for upstream files: **do not delete or rewrite one because the fork
does not use it.** Leave it as upstream has it and simply do not build or ship
it. The root `Makefile` and `luggage/` are the example: no fork release runs
them, and they stay. Every line the fork changes in an upstream file is a
place a later merge can conflict, so change one only when the shipped package
needs it, and keep the change small.

One exception already exists and is history, not a pattern to repeat: when the
client was ported, the Go and Bazel tree was removed (`cmd/`, `pkg/`, `tools/`,
`authmod/`, the Bazel and Go module files, and the root `Filevault.swift`,
`Keychain.swift`, `Logging.swift` and `Preferences.swift`, which moved into
`Sources/CryptCore/`). An upstream change to one of those files cannot merge;
it is ported, as described below.

## Upstream files the fork modifies

These are the conflict spots. The helper's `status` command prints the current
list; this is what each change is for.

| File | What the fork changed |
| --- | --- |
| `Package/postinstall` | Rewritten body: registers the login mechanisms with the app's executable, writes `/etc/paths.d/crypt`, checks the app's signature and Keychain access, loads both LaunchDaemons without a restart, removes an old `/Library/Crypt/checkin`. Keep the fork's version and port any new upstream step into it. |
| `Package/com.grahamgilbert.crypt.plist` | `ProgramArguments` is the app's executable with `--cli`; the log paths are under `/Library/Managed Encryption/logs`. |
| `Package/Distribution-Template` | arm64 only, minimum macOS 14, no restart on conclusion. |
| `Package/PackageInfo` | `postinstall-action` is `none`: no restart. |
| `Package/newsyslog.d/crypt.conf` | Rotates the launchd log in `/Library/Managed Encryption/logs`. |
| `Crypt/Mechanisms/Check.swift` | The plugin's key handling calls the shared `CryptCore` code. This is escrow behaviour: review any conflict here with the caution above. |
| `Core.swift` | Logging calls go through `cryptLog`. |
| `Crypt.xcodeproj/project.pbxproj` | The `authmod` target is gone and the plugin compiles the `Sources/CryptCore` files. On a conflict, take upstream's change and re-check that the plugin target still lists every `CryptCore` source. |
| `Makefile` | Earlier fork edits to the luggage build. No release uses it; do not edit it further. |
| `README.md`, `CHANGELOG.md` | The fork's commands, settings and release notes. Keep both sides. |
| `Example Crypt Profile.mobileconfig` | Settings the Swift client reads in place of the curl options. |
| `.gitignore` | SwiftPM build folders and `/.worktrees/`. |

## The record of the upstream base

`.agents/upstream.json` records which upstream release the fork contains:

| Key | Meaning |
| --- | --- |
| `repository` | The upstream repository, `grahamgilbert/crypt` |
| `default_branch` | Upstream's default branch |
| `tag` | The newest upstream release tag whose changes the fork contains |
| `commit` | The full commit that tag points at |

Every reader goes through `Package/read-upstream.sh`, which refuses a value
outside a strict pattern: the tag and branch are letters, digits, dot,
underscore and hyphen, starting with a letter or digit, and the commit is a
full hex sha. The values are only ever passed on as quoted variables or
through the environment, never pasted into command text.

The app build stamps `tag` into the app's `Info.plist` as `UpstreamVersion`,
and the release workflow opens the release notes with
`Upstream: grahamgilbert/crypt <tag> (<short sha>)`. Update the file in the
same pull request that brings an upstream release in, and never otherwise.

## The helper

`.agents/skills/upstream-sync/sync` wraps the git commands. It uses only `git`
and `gh`, fetches from upstream, pushes nowhere, and refuses to run when
`origin` is upstream itself or is not a fork of it. It checks every value from
`.agents/upstream.json` and its own `<tag>` argument against a strict pattern
(letters, digits, dot, underscore and hyphen) before using one in a ref,
branch or folder name.

Show how far apart the fork and upstream are, the recorded and the newest
upstream release, which upstream tags are merged and may be pushed to the fork
and which are not merged yet, and the upstream files the fork modifies:

```
.agents/skills/upstream-sync/sync status
```

Create the worktree and branch for an upstream release and attempt the merge.
The merge is left staged or stopped on its conflicts, and nothing is committed
or pushed:

```
.agents/skills/upstream-sync/sync start <tag>
```

## The update procedure

1. Check where things stand. The helper adds the `upstream` remote if it is
   missing and fetches it with its tags.

```
.agents/skills/upstream-sync/sync status
```

2. Start the sync for the upstream release tag you want. This creates
   `.worktrees/sync-upstream-<tag>` on the branch `sync/upstream-<tag>`, cut
   from the fork's `origin/master`, and merges the tag into it.

```
.agents/skills/upstream-sync/sync start <tag>
```

   The same steps by hand, if the helper cannot be used, are to fetch
   upstream's branch and its tags. The tags go into their own namespace,
   `refs/upstream-tags/`, and not into `refs/tags/`, so an upstream tag can
   never be mistaken for one of the fork's refs:

```
git fetch --no-tags upstream '+refs/heads/master:refs/remotes/upstream/master' '+refs/tags/*:refs/upstream-tags/*'
```

   then create the worktree and branch from the fork's default branch, named
   in full:

```
git worktree add -b sync/upstream-<tag> .worktrees/sync-upstream-<tag> refs/remotes/origin/master
```

   and, inside that worktree, merge the upstream tag from its namespace
   without committing:

```
git merge --no-commit --no-ff refs/upstream-tags/<tag>
```

   Always write refs in full like this (`refs/remotes/origin/master`,
   `refs/remotes/upstream/master`, `refs/upstream-tags/<tag>`). A short name
   such as `master` or `6.0.1` resolves to whichever ref git finds first, and
   an upstream tag or branch with the same name as a local ref would then be
   used in its place.

3. Resolve the conflicts, working in the worktree. Use the table above for
   the modified files. For a file the fork no longer has (git reports it as
   deleted by us), do not bring it back: read what upstream changed in it,
   port that as the next section describes, and keep the file removed.

```
git rm <path>
```

4. Read the whole upstream change, not only the conflicts. A merge that
   applies cleanly can still leave behaviour behind, because the code that
   upstream changed may not be the code the fork runs. List what the release
   changed:

```
git log --oneline refs/upstream-tags/<previous tag>..refs/upstream-tags/<tag>
```

5. Update `.agents/upstream.json`: set `tag` to the new tag and `commit` to
   the commit it points at, which this prints:

```
git rev-parse 'refs/upstream-tags/<tag>^{commit}'
```

6. Add a line to the Unreleased section of `CHANGELOG.md` naming the upstream
   release and what came with it.

7. Test, as the Testing section below describes.

8. Commit the merge, push the branch to `origin` and open the pull request
   against the fork's `master`. Name the fork explicitly so the request cannot
   land on upstream:

```
gh pr create -R <fork owner>/crypt --base master
```

9. Only after the sync pull request has merged, give the fork a reference to
   the upstream release by pushing that one upstream tag, to `origin` only.
   Do not push it earlier and do not push every upstream tag the fork lacks:
   a tag in the fork for code that was never merged looks reviewed when it is
   not. `sync status` says which upstream tags are merged and may be pushed,
   and marks the rest "do not push": those not merged yet, and any
   upstream tag that is not a plain version number, such as one shaped like
   the fork's own release names or named like a branch. It never pushes
   itself.
   The fork's release workflow starts only on the fork's own
   `vYYYY.MM.DD.HHMM` and `pilot-vYYYY.MM.DD.HHMM` names and its first step
   refuses any other tag, so an upstream version tag cannot start a release.

```
git push origin refs/upstream-tags/<tag>:refs/tags/<tag>
```

## When a merge does not apply: porting

The fork is a port, so much of what upstream changes lives in code the fork
replaced. Upstream fixes a bug in `pkg/checkin/escrow.go`; the fork has no
such file, and the merge either conflicts as deleted or, worse, merges
cleanly into nothing. Be honest about this in the pull request: say what was
merged and what was ported.

To carry such a change over:

1. Read the upstream diff for the files the fork replaced.

```
git diff refs/upstream-tags/<previous tag> refs/upstream-tags/<tag> -- cmd pkg authmod Filevault.swift Keychain.swift Logging.swift Preferences.swift
```

2. Work out the behaviour, not the code: what does the client now do that it
   did not do before, for which input, with what result?
3. Find where the fork does the same job. The Go packages map to Swift like
   this:

| Upstream | Fork |
| --- | --- |
| `pkg/checkin/` | `Sources/CryptCore/Escrow.swift`, `ServerClient.swift`, `Sources/checkin/Commands/` |
| `pkg/pref/` | `Sources/CryptCore/Preferences.swift`, `Settings.swift` |
| `pkg/utils/keychain.go` | `Sources/CryptCore/Keychain.swift`, `KeyStore.swift` |
| `pkg/utils/` (console user, exec, computer name, OS version) | `Sources/CryptCore/DeviceInfo.swift`, `ProcessRunner.swift` |
| `pkg/utils/curl.go` | `Sources/CryptCore/ServerClient.swift` (URLSession; no curl) |
| `pkg/authmechs/` | `Sources/CryptCore/AuthMechs.swift` |
| `cmd/main.go` | `Sources/checkin/Checkin.swift` and `Commands/` |
| root `Filevault.swift`, `Keychain.swift`, `Logging.swift`, `Preferences.swift` | the files of the same name in `Sources/CryptCore/` |

4. Port the behaviour into the Swift sources with a test that fails without
   it. Upstream's own test for the change, where there is one, says what the
   case is.
5. If the fork already behaves that way, or the change does not apply (a curl
   option, a Bazel rule), say so in the pull request rather than porting
   nothing silently.
6. Record the upstream tag in `.agents/upstream.json` only when everything in
   that release is merged, ported or explicitly set aside.

A ported change to escrow behaviour falls under the caution at the top: its
own review and its own tests.

## Testing

The helper has its own tests, which build throwaway repositories and use no
network. `Package/check-layout.sh` runs them too:

```
.agents/skills/upstream-sync/test-sync
```

Run builds and tests on a build machine, not on a desktop someone is working
at, and never touch the authorization database on a machine in use.

The escrow engine's tests, at the repository root:

```
swift test
```

The app's tests:

```
swift test --package-path ManagedEncryptionEscrow
```

The install layout and a dry run of the install scripts against a throwaway
folder, with `launchctl`, `chown`, `codesign`, `pkgutil` and the app's
executable replaced by stubs. It needs no privileges and changes nothing
outside a temporary folder:

```
Package/check-layout.sh
```

The package itself, unsigned. This builds the plugin and the app and fails if
the payload breaks the layout:

```
Package/build-unsigned-pkg.sh <version> <build-number>
```

None of these proves an install. Before a release that changes the install
scripts, the plugin or the Keychain handling, install a signed build on a test
Mac or virtual machine kept for that purpose: confirm the login mechanisms are
registered, both LaunchDaemons run the app's executable, a new recovery key is
generated at login and reaches the server, and an upgrade from the previous
release keeps reading the existing key.

## Cutting a release

Versions are the date and time of the release, local time, never semver:

```
date +%Y.%m.%d.%H%M
```

A release is a tag on the fork's `master`. The fork uses two tag forms and
leaves existing tags alone: `v<version>` for a release and `pilot-v<version>`
for a prerelease. Upstream's own tags (`6.0.1` and so on) are plain numbers
and are never moved, renamed or reused. Create and push the tag to `origin`:

```
git tag v<version> refs/remotes/origin/master
```

```
git push origin v<version>
```

The tag starts `.github/workflows/release.yml`, which builds
`Crypt-<version>.pkg` and attaches it to a release titled `Crypt <version>`
whose notes begin with the upstream line. The package is unsigned and not
notarised: whoever deploys it signs every binary inside, innermost first, with
the app signed under the identifier `checkin`, then signs the package.

What the workflow's checks guard:

| Check | What it guards |
| --- | --- |
| `swift test` | The escrow engine's behaviour, including who may read a recovery key |
| `Package/check-layout.sh` | The LaunchDaemons run the app's executable; nothing is built under `/Library/Crypt`; no link is created; an upgrade removes the old `checkin` and leaves the plugin and other content alone; a wrongly signed app, an unreadable Keychain item or macOS 13 is refused before the schedule changes |
| The version step | A release tag is `YYYY.MM.DD.HHMM`; the plugin's build number comes from it, so it sorts above upstream's |
| The first step and the tag filter | Only a `vYYYY.MM.DD.HHMM` or `pilot-vYYYY.MM.DD.HHMM` tag builds a release; an upstream version tag never does |
| The default-branch step | The tagged commit is on the fork's default branch, so a release is only ever built from merged code |
| The upstream step | Every field of `.agents/upstream.json` passes `Package/read-upstream.sh` |
| `Package/build-unsigned-pkg.sh` | The plugin and the app are arm64; the plugin carries the build number; the app has exactly one executable and carries `UpstreamVersion`; the payload has `/etc/paths.d/crypt`, both LaunchDaemons, nothing under `/Library/Crypt` and no link |

After a release, write its notes under the upstream line: what changed, and
for a sync, which upstream release came in and what was ported by hand.
