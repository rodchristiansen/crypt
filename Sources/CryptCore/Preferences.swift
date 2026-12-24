/*
 Crypt
 
 Copyright 2025 The Crypt Project.
 
 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at
 
 http://www.apache.org/licenses/LICENSE-2.0
 
 Unless required by applicable law or agreed to in writing, software
 distributed under the License is distributed on an "AS IS" BASIS,
 WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 See the License for the specific language governing permissions and
 limitations under the License.
 */
import Foundation
import os.log

public let cryptBundleID = "com.grahamgilbert.crypt"

public enum Preference: String, CaseIterable, Sendable {
  case AppsAllowedToChangeKey
  case AppsAllowedToReadKey
  case GenerateNewKey
  case InvisibleInKeychain
  case KeychainKeyDate
  case KeychainUIPromptDescription
  case LastEscrow
  case LastValidation
  case OutputPath
  case RefusedCount
  case RefusedSetup
  case RefusedUntil
  case RemovePlist
  case RotatedKey
  case RotateUsedKey
  case ServerURL
  case SkipUsers
  case StoreRecoveryKeyInKeychain
  case ValidateKey

  // Read by the checkin binary.
  case APIKey
  case APIKeyHeader
  case CommonNameForEscrow
  case KeyEscrowInterval
  case LogLevel
  case ManageAuthMechs
  case PostRunCommand
  case ServerRetryAttempts
  case ServerTimeout

  // Default preferences as a computed property
  public static var defaultPreferences: [Preference: Any] {
    return [
      .AppsAllowedToChangeKey: [],
      .AppsAllowedToReadKey: [legacyCheckinPath],
      .GenerateNewKey: false,
      .InvisibleInKeychain: false,
      .KeychainUIPromptDescription: "Crypt FileVault Recovery Key",
      .LastEscrow: Date(timeIntervalSince1970: 0),
      .OutputPath: "/var/root/crypt_output.plist",
      .RemovePlist: true,
      .RotateUsedKey: true,
      .RotatedKey: false,
      .SkipUsers: [],
      .StoreRecoveryKeyInKeychain: true,
      .ValidateKey: true,
      .APIKeyHeader: "X-API-Key",
      .CommonNameForEscrow: "",
      .KeyEscrowInterval: 1,
      .LogLevel: "INFO",
      .ManageAuthMechs: true,
      .ServerRetryAttempts: 3,
      .ServerTimeout: 30
    ]
  }
}

/// The configuration file consulted after the preference domain, so a value can
/// be supplied on a machine that is not managed by a configuration profile.
public let cryptConfigPath = "/Library/Managed Encryption/config.plist"

/// Environment variable name for a preference: `ServerURL` becomes
/// `CRYPT_SERVER_URL`, matching the convention used by the Windows client.
func environmentName(for key: Preference) -> String {
  var out = ""
  for (index, character) in key.rawValue.enumerated() {
    if character.isUppercase, index > 0, !out.hasSuffix("_") {
      let previous = Array(key.rawValue)[index - 1]
      if previous.isLowercase || previous.isNumber { out.append("_") }
    }
    out.append(character)
  }
  return "CRYPT_" + out.uppercased()
}

/// The configuration file, read once. Property list values are `Any`, which
/// carries no concurrency guarantee of its own; the dictionary is never
/// mutated after it is read, which is what makes the unchecked conformance
/// honest.
private final class ConfigFile: @unchecked Sendable {
  static let shared = ConfigFile()
  let values: [String: Any]

  init() {
    guard isTrustedConfigFile(atPath: cryptConfigPath),
          let data = FileManager.default.contents(atPath: cryptConfigPath),
          let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
          let dictionary = plist as? [String: Any]
    else {
      values = [:]
      return
    }
    values = dictionary
  }
}

public enum PrivilegedPreferences {
  @TaskLocal fileprivate static var config: ConfigFile?

  /// Match the old helper's clean process environment and read a fresh
  /// configuration snapshot at the start of each manual run.
  public static func withManualRun<T>(
    _ operation: () async -> T
  ) async -> T {
    await $config.withValue(ConfigFile(), operation: operation)
  }
}

/// A configuration file is only worth reading when nobody but root could have
/// written it: a regular file, not a link, owned by root and not writable by
/// group or others. checkin runs as root and sends the recovery key wherever
/// `ServerURL` points, so a file a standard user could plant must be ignored.
func isTrustedConfigFile(atPath path: String) -> Bool {
  var info = stat()
  guard lstat(path, &info) == 0 else { return false }
  guard (info.st_mode & S_IFMT) == S_IFREG else {
    cryptLog("Ignoring %{public}@: not a regular file.", log: prefLog, type: .error, path)
    return false
  }
  guard info.st_uid == 0, info.st_mode & (S_IWGRP | S_IWOTH) == 0 else {
    cryptLog("Ignoring %{public}@: it must be owned by root and writable only by root.", log: prefLog, type: .error, path)
    return false
  }
  return true
}

/// Coerces a string drawn from the environment or the configuration file into
/// the type the default for that key implies, so callers can keep casting the
/// result to the type they expect.
public func coerce(_ value: Any, like template: Any?) -> Any {
  guard let text = value as? String else { return value }
  switch template {
  case is Bool:
    return ["1", "true", "yes", "on"].contains(text.lowercased())
  case is Int:
    return Int(text) ?? 0
  case is [String]:
    return text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
  case is Date:
    return ISO8601DateFormatter().date(from: text) ?? Date(timeIntervalSince1970: 0)
  default:
    return text
  }
}

/// Where the value for a key came from. Used by `checkin config` to explain a
/// resolved configuration rather than only printing it.
public enum PreferenceSource: String, Sendable {
  case profile = "configuration profile"
  case domain = "preference domain"
  case environment = "environment"
  case file = "configuration file"
  case builtIn = "built-in default"
  case unset = "unset"
}

/// The places a setting can come from, separated so the order they are
/// consulted in can be tested without a real profile or preference file.
struct PreferenceLayers {
  /// A value a configuration profile forces, or nil when the key is not managed.
  var profile: (String) -> Any?
  /// A value written locally, in `/Library/Preferences` or root's own domain.
  var domain: (String) -> Any?
  var environment: [String: String]
  var file: [String: Any]

  static var live: PreferenceLayers {
    PreferenceLayers(
      profile: { key in
        guard CFPreferencesAppValueIsForced(key as CFString, cryptBundleID as CFString) else { return nil }
        return CFPreferencesCopyAppValue(key as CFString, cryptBundleID as CFString)
      },
      domain: { key in
        guard !CFPreferencesAppValueIsForced(key as CFString, cryptBundleID as CFString) else { return nil }
        return CFPreferencesCopyAppValue(key as CFString, cryptBundleID as CFString)
      },
      environment: PrivilegedPreferences.config == nil ? ProcessInfo.processInfo.environment : [:],
      file: (PrivilegedPreferences.config ?? ConfigFile.shared).values
    )
  }
}

/**
 Resolves a key, reporting which layer answered.

 A value forced by a configuration profile always wins, then a value written
 into the preference domain (`/Library/Preferences`), then the process
 environment, then the configuration file at
 `/Library/Managed Encryption/config.plist`, and finally the built-in default.
 The environment never overrides what a profile or an administrator set; a
 one-off override for a single run belongs on the command line.
 */
func resolvePref(key: Preference, layers: PreferenceLayers) -> (value: Any?, source: PreferenceSource) {
  let fallback = Preference.defaultPreferences[key]

  if let value = layers.profile(key.rawValue) {
    return (value, .profile)
  }
  if let value = layers.domain(key.rawValue) {
    return (value, .domain)
  }
  if let fromEnvironment = layers.environment[environmentName(for: key)], !fromEnvironment.isEmpty {
    return (coerce(fromEnvironment, like: fallback), .environment)
  }
  if let fromFile = layers.file[key.rawValue] {
    return (coerce(fromFile, like: fallback), .file)
  }
  if let fallback {
    return (fallback, .builtIn)
  }
  return (nil, .unset)
}

/**
 Retrieves a preference value, in the order described on `resolvePref`.

 - Parameter key: The preference key to retrieve the value for.
 - Returns: The preference value, or nil if the key has no value at any layer.
 */
public func getPref(key: Preference) -> Any? {
  let (value, source) = resolvePref(key: key, layers: .live)
  if source == .unset {
    cryptLog("Did not find a default for key: %{public}@, returning nil", log: prefLog, type: .debug, key.rawValue)
  }
  return value
}

/// Resolves a key the same way `getPref` does, reporting which layer answered.
public func getPrefWithSource(key: Preference) -> (value: Any?, source: PreferenceSource) {
  resolvePref(key: key, layers: .live)
}

// MARK: - Typed accessors

public func prefString(_ key: Preference) -> String {
  getPref(key: key) as? String ?? ""
}

public func prefBool(_ key: Preference) -> Bool {
  if let value = getPref(key: key) as? Bool { return value }
  if let number = getPref(key: key) as? NSNumber { return number.boolValue }
  return false
}

public func prefInt(_ key: Preference) -> Int {
  if let value = getPref(key: key) as? Int { return value }
  if let number = getPref(key: key) as? NSNumber { return number.intValue }
  return 0
}

public func prefArray(_ key: Preference) -> [String] {
  getPref(key: key) as? [String] ?? []
}

public func prefDate(_ key: Preference) -> Date {
  getPref(key: key) as? Date ?? Date(timeIntervalSince1970: 0)
}

/**
 Retrieves a managed preference.
 
 This function checks the specified preference domain for a managed preference.
 If a preference is found, it logs the preference and checks if it is enforced.
 
 - Parameter key: The preference key to check.
 - Returns: A tuple containing the preference value and a boolean indicating if it is enforced, or nil if no preference is found.
 */
public func getManagedPref(key: Preference) -> (Any?, Bool?) {

  cryptLog("Checking %{public}@ preference domain for managed preference.", type: .info, cryptBundleID)

  if let preference = getPref(key: key) as Any? {
    cryptLog("Found preference: %{public}@ with value: %{public}@", log: prefLog, type: .info, key.rawValue, String(describing: preference))

    if CFPreferencesAppValueIsForced(key.rawValue as CFString, cryptBundleID as CFString) {
      cryptLog("Preference %{public}@ is enforced.", log: prefLog, type: .info, key.rawValue)
      return (preference, true)
    }

    cryptLog("Preference %{public}@ is not enforced.", log: prefLog, type: .info, key.rawValue)
    return (preference, false)
  }

  cryptLog("No preference found for key: %{public}@", log: prefLog, type: .info, key.rawValue)
  return (nil, nil)
}

/// Sets a preference in the com.grahamgilbert.crypt domain
///
///
/// - Parameters:
///   - key: The string name of the key you want to set
///   - value: The value in Any that you want to set
///
/// - Returns: A Boolean of success.
public func setPref(key: Preference, value: Any) -> Bool {
  Foundation.CFPreferencesSetValue(key.rawValue as CFString, value as CFPropertyList, cryptBundleID as CFString, kCFPreferencesAnyUser, kCFPreferencesCurrentHost)

  let syncStatus = CFPreferencesAppSynchronize(cryptBundleID as CFString)

  return syncStatus
}
