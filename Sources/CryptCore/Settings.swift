/*
 Crypt

 Copyright 2025 The Crypt Project.

 Licensed under the Apache License, Version 2.0 (the "License").
 See LICENSE for the full text.
 */
import Foundation

/// Preference access for the check-in, replaceable in tests.
struct Settings: Sendable {
  var get: @Sendable (Preference) -> Any?
  var set: @Sendable (Preference, Any) -> Bool

  static let live = Settings(get: { getPref(key: $0) }, set: { setPref(key: $0, value: $1) })

  func string(_ key: Preference) -> String { get(key) as? String ?? "" }
  func bool(_ key: Preference) -> Bool { (get(key) as? NSNumber)?.boolValue ?? false }
  func int(_ key: Preference) -> Int { (get(key) as? NSNumber)?.intValue ?? 0 }
  func array(_ key: Preference) -> [String] { get(key) as? [String] ?? [] }
  func date(_ key: Preference) -> Date { get(key) as? Date ?? Date(timeIntervalSince1970: 0) }
}
