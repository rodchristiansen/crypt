# Crypt

**WARNING:** As this has the potential for stopping users from logging in, extensive testing should take place before deploying into production.

Crypt is an authorization plugin that will enforce FileVault 2, and then submit it to an instance of [Crypt Server](https://github.com/grahamgilbert/crypt-server). Crypt supports macOS 14 and above. For macOS 13, use the last release that installed `/Library/Crypt/checkin`. For versions below 13.0, please use version 4.1.0. For versions below 11.0, please use version 4.0.0. For versions below 10.12 please use version 2 and below.

When using Crypt with macOS 10.15 and higher, you will also need to deploy a PPC TCC profile via user approved MDM to allow Crypt to enable FileVault. [An example can be found here.](https://github.com/grahamgilbert/crypt/blob/master/ppctcc_example.mobileconfig)

## Features

- Uses native authorization plugin so FileVault enforcement cannot be skipped.
- Escrow is delayed until there is an active user, so FileVault can be enforced when the Mac is offline.
- Administrators can specify a series of username that should not have to enable FileVault (IT admin, for example).
- Can securely store the recovery key in the keychain.
- Escrows over URLSession with configurable timeouts, retries and mutual TLS — no `curl` is invoked and the key never passes through an argument or a temporary file.
- Configuration resolves from the environment, a configuration profile, a file, then built-in defaults, and `managedencryptionescrow config list` shows which layer won.

## The managedencryptionescrow command

The package installs one app, `/Applications/Utilities/Managed Encryption Escrow.app`,
and its one executable, `Contents/MacOS/managedencryptionescrow`, is the
client. The same binary is the scheduled escrow run, the Prefs / Run / Logs
window and the window's privileged helper. Nothing is installed under
`/Library/Crypt`, and there is no link to the executable anywhere: the package
puts its folder on `PATH` with `/etc/paths.d/crypt`, so a new shell finds
`managedencryptionescrow` by name. An upgrade removes the
`/Library/Crypt/checkin` earlier builds installed; a script that called it now
calls `managedencryptionescrow` with the same arguments.

Run as root without arguments — as the launch daemon does — it escrows the key
if one is due:

```
$ sudo managedencryptionescrow
```

`sudo` may not pass your `PATH` on; the full path always works:

```
$ sudo "/Applications/Utilities/Managed Encryption Escrow.app/Contents/MacOS/managedencryptionescrow"
```

The other subcommands are for an administrator at the keyboard:

| Command | What it does |
| --- | --- |
| `managedencryptionescrow escrow [--force]` | Escrow now. `--force` ignores `KeyEscrowInterval`. |
| `managedencryptionescrow rotate [--force]` | Discard the held key so a new one is generated at the next login. Without `--force` it stops if the key is still valid. |
| `managedencryptionescrow verify [--json]` | Report FileVault state, whether a key is held, whether it still unlocks the disk, and when it was last escrowed. |
| `managedencryptionescrow config list [--json]` | Show every setting, its value, and which layer supplied it. |
| `managedencryptionescrow config get <key>` / `config set <key> <value>` | Read or write one setting. |
| `managedencryptionescrow auth-mechs install\|uninstall\|check` | Manage the login window mechanisms. |

Every command takes `--verbose` for debug detail and `--quiet` to write only to
the log. The single-dash flags of earlier versions (`-install`, `-uninstall`,
`-check-auth-mechs`, `-version`) still work.

`managedencryptionescrow` exits 0 on success and uses distinct codes otherwise, so a management
system can tell the cases apart: 2 not root, 3 configuration error, 4 no
recovery key, 5 escrow failed, 6 the key is invalid, 7 the login mechanisms are
missing, 8 the server could not be reached.

## Logging

Both the plugin and `managedencryptionescrow` append to `/Library/Managed Encryption/logs/crypt.log`
as `[yyyy-MM-dd HH:mm:ss] LEVEL  Category: message`, alongside the unified log
under the `com.grahamgilbert.crypt` subsystem. `managedencryptionescrow` rolls the file daily
and keeps thirty generations. Set the floor with the `LogLevel` preference
(`DEBUG`, `INFO`, `WARN`, `ERROR`) or raise it for one run with `--verbose`.

## Configuration

Settings are resolved in this order, first match wins:

1. A value forced by a configuration profile in the `com.grahamgilbert.crypt`
   domain. Nothing below it can override it, so a profile is the way to pin the
   escrow server. An example profile can be found [here](https://github.com/grahamgilbert/crypt/blob/master/Example%20Crypt%20Profile.mobileconfig).
2. A value written into `/Library/Preferences/com.grahamgilbert.crypt.plist`.
3. The process environment. Every preference has a `CRYPT_`-prefixed, upper
   snake-cased name, so `ServerURL` is `CRYPT_SERVER_URL`. The environment never
   overrides a profile or a value an administrator wrote.
4. `/Library/Managed Encryption/config.plist`, for a machine that is not managed
   by a profile. It is read only when it is a regular file owned by root and
   writable by nobody else.
5. The built-in default.

`managedencryptionescrow config list` prints what each setting resolved to and which of those
layers answered.

### ServerURL

The `ServerURL` preference sets your Crypt Server. Crypt will not enforce FileVault if this preference isn't set.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt ServerURL "https://crypt.example.com"
```

### ManageAuthMechs

By default, Crypt will ensure the Authentication Mechanisms are set up correctly. If you want to disable this, you can set the `ManageAuthMechs` preference to `FALSE`.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt ManageAuthMechs -bool FALSE
```

### SkipUsers

The `SkipUsers` preference allows you to define an array of users that will not be forced to enable FileVault.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt SkipUsers -array-add adminuser
```

### RemovePlist

This concerns the output file only, so it matters when `StoreRecoveryKeyInKeychain` is `FALSE`. In keychain mode a missing key is generated at the next login, and keys are validated and rotated, whatever this is set to. A key an older version left in the output file is sent, moved into the keychain and the file removed.

By default, the plist with the FileVault Key will be removed once it has been escrowed. In a future version of Crypt, there will be the possibility of verifying the escrowed key with the client. In preparation for this feature, you can now choose to leave the key on disk.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt RemovePlist -bool FALSE
```

### RotateUsedKey

For macOS 10.14 and below, Crypt2 can rotate the recovery key, if the key is used to unlock the disk. There is a small caveat that this feature only works if the key is still present on the disk. This is set to `TRUE` by default.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt RotateUsedKey -bool FALSE
```

For macOS 10.15 and above, you may want to use the `ROTATE_VIEWED_SECRETS` key in [Crypt Server](https://github.com/grahamgilbert/Crypt-Server#settings) if you want the client to get instructions to rotate the key.

### ValidateKey

Crypt validates the recovery key it holds when a check-in is due, at most once per `KeyEscrowInterval`. If the key fails validation it is removed so it can be regenerated on next login. This is set to `TRUE` by default.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt ValidateKey -bool FALSE
```

### OutputPath

You can define a new location for where the recovery key is written to. Default for this is `'/var/root/crypt_output.plist'`.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt OutputPath "/path/to/different/location"
```

### KeyEscrowInterval

You can define the time interval in Hours for how often Crypt tries to re-escrow the key, after the first successful escrow. Default for this is `1` hour.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt KeyEscrowInterval -int 2
```

### ServerTimeout

How long, in seconds, to wait for the Crypt server before giving up on one attempt. Defaults to 30.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt ServerTimeout -int 60
```

### ServerRetryAttempts

How many times to try the escrow request before reporting a failure. Attempts are spaced a second further apart each time. Defaults to 3.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt ServerRetryAttempts -int 5
```

### APIKey and APIKeyHeader

An optional token sent with the escrow request, for a Crypt server sitting behind a gateway that requires one. `APIKeyHeader` names the header and defaults to `X-API-Key`.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt APIKey -string "your-token"
```

When the server answers 401 or 403, `managedencryptionescrow` logs that it was refused and waits before asking again: 30 minutes, then 1, 2 and 4 hours, then every 6 hours. A change to `ServerURL` or `APIKeyHeader`, adding or removing `APIKey`, a new recovery key or `managedencryptionescrow escrow --force` ends the wait. A replaced `APIKey` is picked up at the next attempt.

### LogLevel

The lowest level written to the log: `DEBUG`, `INFO` (the default), `WARN` or `ERROR`.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt LogLevel -string "DEBUG"
```

### PostRunCommand

A command run after Crypt removes a key, because it failed validation or the server asked for a rotation. A new key needs the user to log in again, so use this to prompt a logout or reboot if you have a tool that can. Give one program as a string, its full path, and it is passed the output path. Give a program with arguments as an array, and it gets exactly those arguments. No shell is involved. The command is started and left to run: `managedencryptionescrow` does not wait for it, and its failure changes nothing.

### AppsAllowedToChangeKey

An array of applications allowed to change the ACLs for the FileVault recovery key in the keychain. This most likely doesn't need to be changed from it's default. Only works with `StoreRecoveryKeyInKeychain` (Available in Crypt version 6 and later)

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt AppsAllowedToChangeKey -array "/path/to/app1" "/path/to/app2"
```

### AppsAllowedToReadKey

An array of applications allowed to read the FileVault recovery key. Only works with `StoreRecoveryKeyInKeychain` (Available in Crypt version 6 and later)

The default is the client. It is written as "/Library/Crypt/checkin", the path earlier builds installed, and while that entry is in the array Crypt also grants "/Applications/Utilities/Managed Encryption Escrow.app", the executable that escrows now, provided it carries a valid Developer ID signature from the same team as the authorization plugin. So an array that already lists "/Library/Crypt/checkin" keeps working unchanged. An array that names neither path leaves the client unable to read the key, and Crypt may not function correctly.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt AppsAllowedToReadKey -array "/Applications/Utilities/Managed Encryption Escrow.app" "/path/to/custom/app"
```

### InvisibleInKeychain

A boolean value indicating whether the recovery key should be invisible in the Keychain. If set to `true` the recovery will not be viewable in Keychain.app. The icon can still be listable with the `security` command. Default is `false`. (Available in Crypt version 6 and later)

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt InvisibleInKeychain -bool TRUE
```

### KeychainUIPromptDescription

The description shown in the Keychain UI prompt when a process tries to access or modify the item that doesn't have permission. You could use this a way to instruct folks on whether or not to allow it. Default is "Crypt FileVault Recovery Key". (Available in Crypt version 6 and later)

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt KeychainUIPromptDescription -string "Custom FileVault Recovery Key Description"
```

### StoreRecoveryKeyInKeychain

A boolean value indicating whether the recovery key should be stored in the Keychain. Default is `true`. (Available in Crypt version 6 and later)

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt StoreRecoveryKeyInKeychain -bool FALSE
```

### CommonNameForEscrow

A string value matching the Common Name of a client certificate in the macOS keychain. Empty/not set by default. When it is set, the escrow request presents that certificate for mutual TLS. The private key associated with the certificate must be accessible and signable by `/Applications/Utilities/Managed Encryption Escrow.app`.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt CommonNameForEscrow -string "Custom Common Name"
```

### GenerateNewKey

A boolean value indicating that Crypt should generate a new recovery key during login.

```bash
$ sudo defaults write /Library/Preferences/com.grahamgilbert.crypt GenerateNewKey -bool TRUE
```

## Uninstalling

The install package will modify the Authorization DB - you need to remove these entries before removing the Crypt Authorization Plugin. To do this, run `sudo "/Applications/Utilities/Managed Encryption Escrow.app/Contents/MacOS/managedencryptionescrow" auth-mechs uninstall`.

## Building from source

Crypt is Swift throughout: the authorization plugin is an Xcode bundle target,
and the client is the Managed Encryption Escrow app, a SwiftPM package under
`ManagedEncryptionEscrow`. Both share the `CryptCore` sources under
`Sources/CryptCore`.

Build and test the escrow engine on its own. `swift run checkin` runs it from
the source tree as a development convenience; no package installs that binary:

```
$ swift build
$ swift test
```

Build the app whose executable the package ships:

```
$ make -C ManagedEncryptionEscrow app
```

Check the install layout and dry-run the install scripts against a throwaway
folder, with every privileged command stubbed:

```
$ Package/check-layout.sh
```

Build the unsigned package a release publishes:

```
$ Package/build-unsigned-pkg.sh <version> <build-number>
```

For the installer package you will need to configure Xcode to sign the bundle. Instructions for this are out of the scope of this readme, and [are available on Apple's site](https://developer.apple.com/support/code-signing/).

- `make pkg`

## Credits

Crypt couldn't have been written without the help of [Tom Burgin](https://github.com/tburgin) - he is responsible for all of the good code in this project. The bad bits are mine.
