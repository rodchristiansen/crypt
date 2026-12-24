/*
 Crypt

 Copyright 2025 The Crypt Project.

 Licensed under the Apache License, Version 2.0 (the "License").
 See LICENSE for the full text.
 */
import Foundation
import Security

/// A keychain search that failed is not the same answer as an empty keychain.
enum StoredKey: Equatable {
  case key(String)
  case missing
  case unavailable
}

/// Where the check-in keeps the recovery key, replaceable in tests.
protocol RecoveryKeyStoring: Sendable {
  func lookup() -> StoredKey
  /// Adds a key to an empty store. Never replaces one that is already there.
  func add(_ key: String) -> Bool
  func remove() -> Bool
}

struct SystemKeyStore: RecoveryKeyStoring {
  func lookup() -> StoredKey {
    guard let keychain = getSecKeychain(path: systemKeychainPath) else { return .unavailable }
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecMatchSearchList: [keychain],
      kSecAttrLabel: recoveryKeyLabel,
      kSecReturnData: true,
    ]
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    switch KeychainLookup(status: status) {
    case .notFound: return .missing
    case .failed: return .unavailable
    case .found:
      guard let data = result as? Data, let key = String(data: data, encoding: .utf8) else { return .unavailable }
      return key.isEmpty ? .missing : .key(key)
    }
  }

  func add(_ key: String) -> Bool {
    addRecoveryKeyToSystemKeychain(key)
  }

  func remove() -> Bool {
    guard let keychain = getSecKeychain(path: systemKeychainPath) else { return false }
    return deletePasswordByLabel(inKeychain: keychain, withLabel: recoveryKeyLabel)
  }
}
