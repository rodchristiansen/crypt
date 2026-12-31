# Changelog

## Unreleased

Crypt's client is now Swift throughout. The `checkin` binary was rewritten from
Go into a SwiftPM executable that shares the `CryptCore` sources with the
authorization plugin, so the keychain, preference and FileVault handling exists
once rather than twice in two languages. The Go and Bazel trees are gone.

### Install layout
- The package installs one app and one executable:
  `/Applications/Utilities/Managed Encryption Escrow.app/Contents/MacOS/managedencryptionescrow`
  is the scheduled escrow run, the command line client, the window and its
  helper. `/Library/Crypt/checkin` is no longer installed in any form, and an
  upgrade removes the one an earlier build left. Anything else in
  `/Library/Crypt` is left alone.
- `/etc/paths.d/crypt` puts the app's `Contents/MacOS` folder on `PATH`. There
  is no link to the executable anywhere. Every `checkin <subcommand>` is now
  `managedencryptionescrow <subcommand>`, with the same arguments and exit
  codes.
- The authorization plugin, the launchd labels, the bundle identifiers and the
  package identifier are unchanged.
- The package now needs macOS 14, which the app's executable requires. On
  macOS 13 the installer refuses and the build already on the Mac stays.
- `make dist`, the upstream luggage build that no release of this fork uses,
  is unchanged and still stages a `checkin` binary; build the package with
  `Package/build-unsigned-pkg.sh`.
- The default `AppsAllowedToReadKey` policy grants the app access to a new
  recovery key when the app carries a valid Developer ID signature from the
  same team as the code storing the key (the authorization plugin, or the app
  itself), and no longer needs a `checkin` binary on disk to compare it with.
  While an old `checkin` is still present it must share that team too. Code
  with no Developer ID team of its own never adds the app.
- The postinstall proves the app is signed by the installed authorization
  plugin's team before it runs the app for anything, and refuses to move the
  schedule onto an app that cannot read the System Keychain item. It also
  refuses a log folder that is a link or not a folder.
- A release publishes the package only; the loose `checkin` binary is no
  longer attached.

### Upstream reference
- `.agents/upstream.json` records the upstream release the fork is based on.
  The app's `Info.plist` carries it as `UpstreamVersion`, and a release's notes
  open with `Upstream: grahamgilbert/crypt <tag> (<short sha>)`. A release is
  titled `Crypt <version>`.

### Fixes
- In keychain mode, a recovery key that an older version left in its output
  file is sent when the keychain holds none. The file is removed only after the
  server has accepted the key and it has been stored and read back.
- When the keychain refuses a newly generated key, the key is written to the
  output file and sent from there instead of being lost.
- `RemovePlist` only concerns the output file. In keychain mode it no longer
  turns off key validation, server-requested rotation, or the generation of a
  missing key at login.
- `PostRunCommand` runs only after a key has been removed.
- The login plugin waits a limited time for `fdesetup` and shows no keychain
  prompt.
- A 401 or 403 from the server is logged as a refused check-in and retried
  after 30 minutes, growing to every 6 hours, instead of every 2 minutes.
- Once the keychain has held a key, a key in the output file is used only if
  FileVault accepts it or the plugin wrote it after the keychain refused it. An
  older file is renamed when the keychain key is removed.
- `fdesetup changerecovery` writes to a root-only file, so a new key survives
  the login process ending before it finishes.
- `PostRunCommand` takes a program and its arguments as an array, runs without
  a shell, and is left running on its own, so it cannot fail or delay the
  check-in.
- Keys are validated only when a check-in is due, at most once per
  `KeyEscrowInterval`.

### Enhancements

- The package no longer asks for a restart, so a software manager can install
  it unattended. The postinstall reloads the checkin LaunchDaemon so the new
  binary runs at once, and SecurityAgent picks up the new login plugin at the
  next login.
- Escrow goes over URLSession rather than shelling out to `/usr/bin/curl`, with
  configurable timeouts (`ServerTimeout`), retries (`ServerRetryAttempts`) and
  an optional API key (`APIKey`, `APIKeyHeader`). Mutual TLS via
  `CommonNameForEscrow` now uses the same request path as everything else.
- `checkin` gained subcommands: `escrow`, `rotate`, `verify`, `config` and
  `auth-mechs`. The single-dash flags of earlier versions still work.
- `checkin verify` reports FileVault state, whether a key is held, whether it
  still unlocks the disk, and when it was last escrowed, as text or JSON.
- `checkin config list` shows every setting, its resolved value, and which layer
  supplied it.
- Configuration now resolves from the environment (`CRYPT_SERVER_URL` and
  friends), then the preference domain, then `/Library/Managed Encryption/config.plist`,
  then the built-in default.
- Distinct exit codes so a management system can tell a configuration problem
  from a server problem from a machine with no key yet.
- Serial number, hardware UUID, computer name and OS version are read through
  IOKit, SystemConfiguration and ProcessInfo instead of by parsing `scutil` and
  `sw_vers` output.
- `LogLevel` sets the floor for the managed log; `--verbose` raises it for one run.

### Removed

- `AdditionalCurlOpts`, which has no meaning now that `curl` is not involved.

## [v4.1.0](https://github.com/grahamgilbert/crypt/compare/4.0.0...4.1.0)

Crypt 4.1.0 only supports macOS 11 and up. Older versions are not supported.

### Fixed in this release

- Preinstall script failed if FoundationPlist.pyc didn't exist #105
- `get_os_version` now works on macOS 12 #107 @discentem

### Enhancements

- All of Crypt is now distributed as Universal2 (No Rosetta required!)
- Python is updated to 3.9.X
- The log file will rotate when it reaches 5MB

## [v4.0.0](https://github.com/grahamgilbert/crypt/compare/3.3.1...4.0.0)

Changes are lost in the mists of time.

## [v3.3.1](https://github.com/grahamgilbert/crypt/compare/3.3.0...3.3.1)

### Fixed in this release

- On Catalina, skip local checking of `usingrecoverykey` after using recovery key to prevent lockout of changing user password (#99 @weswhet)

### Enhancements

- Added documentation on `AdditionalCurlOpts` (#97, #98 @asyiu)
- Example PPPC/TCC profile (@grahamgilbert)
- Document `curl` POST in `checkin` script and use long-form arguments (#93 @erikng)

## [v3.3.0](https://github.com/grahamgilbert/crypt/compare/3.2.1...3.3.0)

### Fixed in this release

- Secrets are no longer visible when inspecting the process (#88 @bdemetris)
- Cleanup the working directory prior to build (#90 @clburlison)

### Enhancements

- Updated to Swift 4.2 (#91 @clburlison)
