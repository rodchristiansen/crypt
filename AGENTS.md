# Crypt (fork)

This repository is a fork of [grahamgilbert/crypt](https://github.com/grahamgilbert/crypt),
the authorization plugin that enforces FileVault and escrows the recovery key
to a Crypt server. It escrows FileVault recovery keys: a change to escrow
behaviour needs its own review and its own tests.

What the fork changes:

- The client is Swift throughout. Upstream's Go `checkin` and its Bazel build
  are replaced by the `CryptCore` and `CryptCheckin` sources under `Sources/`,
  shared with the authorization plugin.
- The package installs one app, `/Applications/Utilities/Managed Encryption Escrow.app`,
  with one executable, `Contents/MacOS/managedencryptionescrow`. That binary is
  the scheduled escrow run, the command line client, the window and its
  privileged helper.
- Nothing is installed under `/Library/Crypt`, and there is no link to the
  executable. `/etc/paths.d/crypt` puts it on `PATH`.
- The authorization plugin keeps its upstream name and location,
  `/Library/Security/SecurityAgentPlugins/Crypt.bundle`, because the macOS
  authorization database names it. Bundle identifiers, launchd labels and the
  package identifier are upstream's too.

Working rules:

- Versions are `YYYY.MM.DD.HHMM`, never semver. Each release also names the
  upstream release it is based on, recorded in `.agents/upstream.json`.
- Keep the fork easy to update from upstream: put fork behaviour in fork-only
  files, and keep edits to files that upstream also has as small as possible.
- Pull requests target this fork's `master`. Nothing is ever pushed to, or
  opened on, the upstream repository.
- Never run the authorization database step (`auth-mechs install`) or install
  the package on a Mac that is in use. `Package/check-layout.sh` dry-runs the
  install scripts with every privileged command stubbed.

To update the fork from upstream, pull in an upstream release or feature,
resolve a sync conflict, or cut a release after a sync, follow the
`upstream-sync` skill in `.agents/skills/upstream-sync/SKILL.md`.
