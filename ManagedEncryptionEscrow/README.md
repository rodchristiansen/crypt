# Managed Encryption Escrow

A Prefs / Run / Logs window for Crypt, installed as
`/Applications/Utilities/Managed Encryption Escrow.app`. It ships inside
`Crypt-<version>.pkg` (package identifier `com.grahamgilbert.Crypt`) beside
the login plugin, and its one executable, `managedencryptionescrow`, is also
the scheduled escrow run (`com.grahamgilbert.crypt`), the command line client
and the privileged helper. `/etc/paths.d/crypt` puts it on `PATH`; nothing is
installed under `/Library/Crypt` and nothing links to it.

- **Prefs** shows Crypt's settings as the escrow engine resolves them. A key a
  configuration profile manages shows its managed value in gray, and only the
  profile can change it. Any other field can be edited; **Save** asks for an
  administrator name and password, then writes the change to
  `/Library/Preferences/com.grahamgilbert.crypt.plist`. When a profile
  manages every setting the window is read-only. The
  API key is shown only as set or not set, and the recovery key is never shown.
- **Run** starts one of a fixed set of escrow runs: Verify, Escrow now,
  Check login mechanisms, and Rotate if invalid (asks for an administrator), and
  streams the output. Anything shaped like a recovery key is redacted before
  it reaches the window.
- **Logs** lists `crypt.log`, its daily rolls and the launchd log under
  `/Library/Managed Encryption/logs`.

The window never runs as root. Runs and preference writes go through the
same executable started with `--helper`, which the Crypt package installs as
the LaunchDaemon `com.grahamgilbert.crypt.helper` and loads in its
postinstall. The package needs macOS 14 or later. The helper:

- accepts only a client signed as `com.grahamgilbert.crypt.gui` by its own
  Team ID, so an unsigned build refuses every client;
- runs only the fixed escrow mode a run names, inside its own process, and
  never a command line a caller supplies;
- writes only the keys the window edits, and only with an authorization
  reference that already holds `system.privilege.admin`. The server URL decides
  where the recovery key is sent, so a standard user can run Verify and Escrow
  but cannot change where the key goes, or discard it.

Sign the helper and the app with the same Developer ID before deployment.

Build and test:

```
swift test
```

```
make app
```

`make app` stages the bundle under `build/pkg-root`; set `SIGNING_IDENTITY_APP`
to sign the helper and the app. The installer is Crypt's:
`Package/build-unsigned-pkg.sh` at the repository root builds it with the app
inside.

Earlier releases shipped the window as a separate
`ManagedEncryptionEscrow-<version>.pkg` (identifier
`com.grahamgilbert.crypt.gui`). The Crypt package's postinstall forgets that
receipt, so the app has one owner after an upgrade.
