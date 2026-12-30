import Security
import XCTest
@testable import CryptCore

final class KeychainMigrationTests: XCTestCase {
  func testProbeSeparatesReadableMissingAndDeniedItems() {
    XCTAssertEqual(RecoveryKeyAccess(status: errSecSuccess, hasData: true), .readable)
    XCTAssertEqual(RecoveryKeyAccess(status: errSecItemNotFound, hasData: false), .empty)
    XCTAssertEqual(RecoveryKeyAccess(status: errSecSuccess, hasData: false), .unavailable)
    XCTAssertEqual(RecoveryKeyAccess(status: errSecAuthFailed, hasData: false), .unavailable)
    XCTAssertEqual(RecoveryKeyAccess(status: errSecInteractionNotAllowed, hasData: false), .unavailable)
  }

  func testProbeReadsOnlyTheRecoveryItemFromAnIsolatedKeychain() throws {
    var interactionBefore = DarwinBoolean(false)
    XCTAssertEqual(SecKeychainGetUserInteractionAllowed(&interactionBefore), errSecSuccess)
    // Fixture creation and item insertion can ask SecurityAgent for approval
    // on a headless runner. Keep those calls noninteractive as well as the probe.
    XCTAssertEqual(SecKeychainSetUserInteractionAllowed(false), errSecSuccess)
    defer { XCTAssertEqual(SecKeychainSetUserInteractionAllowed(interactionBefore.boolValue), errSecSuccess) }

    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }

    let location = directory.appendingPathComponent("probe.keychain").path
    let password = Data("temporary-fixture".utf8)
    var originalSearchList: CFArray?
    XCTAssertEqual(SecKeychainCopySearchList(&originalSearchList), errSecSuccess)
    let searchList = try XCTUnwrap(originalSearchList)

    var created: SecKeychain?
    let createStatus = password.withUnsafeBytes { buffer in
      SecKeychainCreate(location, UInt32(buffer.count), buffer.baseAddress, false, nil, &created)
    }
    defer {
      if let created { SecKeychainDelete(created) }
      SecKeychainSetSearchList(searchList)
    }
    XCTAssertEqual(createStatus, errSecSuccess)
    let keychain = try XCTUnwrap(created)
    XCTAssertEqual(SecKeychainSetSearchList(searchList), errSecSuccess)

    XCTAssertEqual(probeRecoveryKeyAccess(keychainPath: location), .empty)

    let baseItem: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecUseKeychain: keychain,
      kSecAttrAccount: "fixture",
      kSecValueData: Data("non-secret test data".utf8),
    ]
    var unrelated = baseItem
    unrelated[kSecAttrService] = "other-item"
    unrelated[kSecAttrLabel] = "other-item"
    XCTAssertEqual(SecItemAdd(unrelated as CFDictionary, nil), errSecSuccess)
    XCTAssertEqual(probeRecoveryKeyAccess(keychainPath: location), .empty)

    var recoveryItem = baseItem
    recoveryItem[kSecAttrService] = recoveryKeyLabel
    recoveryItem[kSecAttrLabel] = recoveryKeyLabel
    XCTAssertEqual(SecItemAdd(recoveryItem as CFDictionary, nil), errSecSuccess)
    XCTAssertEqual(probeRecoveryKeyAccess(keychainPath: location), .readable)

    XCTAssertEqual(SecKeychainLock(keychain), errSecSuccess)
    XCTAssertEqual(probeRecoveryKeyAccess(keychainPath: location), .unavailable)
    var interactionAfter = DarwinBoolean(false)
    XCTAssertEqual(SecKeychainGetUserInteractionAllowed(&interactionAfter), errSecSuccess)
    XCTAssertFalse(interactionAfter.boolValue)
  }

  func testRespectsCustomReaderPolicy() {
    XCTAssertEqual(recoveryKeyReaders(configured: []), [])
    let customReaders = ["/Applications/Custom Escrow.app", "/bin/ls"]
    XCTAssertEqual(recoveryKeyReaders(configured: customReaders), customReaders)
  }

  func testAddsOnlyTheManagedBundleFromTheLegacySigningTeam() throws {
    guard #available(macOS 14, *) else { throw XCTSkip("The Managed app requires macOS 14.") }
    let configured = [legacyCheckinPath, "/Applications/Custom Escrow.app"]
    let result = recoveryKeyReaders(configured: configured, signingTeam: { path, identifier in
      switch path {
      case legacyCheckinPath:
        XCTAssertNil(identifier)
      case managedEscrowAppPath:
        XCTAssertEqual(identifier, managedEscrowBundleID)
      default:
        XCTFail("Unexpected signing lookup")
        return nil
      }
      return "TEAM"
    }, fileExists: { $0 == legacyCheckinPath })
    XCTAssertEqual(result, configured + [managedEscrowAppPath])
  }

  func testKeepsExistingReadersWhenSignersDiffer() {
    let configured = [legacyCheckinPath]
    XCTAssertEqual(recoveryKeyReaders(configured: configured, signingTeam: { path, _ in
      path == legacyCheckinPath ? "LEGACY" : "OTHER"
    }, fileExists: { $0 == legacyCheckinPath }), configured)
  }

  func testKeepsExistingReadersWhenARemainingCheckinIsNotSigned() {
    let configured = [legacyCheckinPath]
    XCTAssertEqual(recoveryKeyReaders(configured: configured, signingTeam: { path, _ in
      path == managedEscrowAppPath ? "TEAM" : nil
    }, fileExists: { $0 == legacyCheckinPath }), configured)
  }

  func testAddsTheSignedManagedBundleOnceCheckinIsGone() throws {
    guard #available(macOS 14, *) else { throw XCTSkip("The Managed app requires macOS 14.") }
    let configured = [legacyCheckinPath]
    let result = recoveryKeyReaders(configured: configured, signingTeam: { path, identifier in
      XCTAssertEqual(path, managedEscrowAppPath, "A checkin that is gone has no signature to read")
      XCTAssertEqual(identifier, managedEscrowBundleID)
      return "TEAM"
    }, fileExists: { _ in false })
    XCTAssertEqual(result, configured + [managedEscrowAppPath])
  }

  func testNeverAddsAManagedBundleWithoutADeveloperIDSignature() {
    let configured = [legacyCheckinPath]
    XCTAssertEqual(recoveryKeyReaders(
      configured: configured, signingTeam: { _, _ in nil }, fileExists: { _ in false }
    ), configured)
  }

  func testPreservesExplicitManagedReaderWithoutDuplicatingIt() {
    let configured = [legacyCheckinPath, managedEscrowAppPath, "/Applications/Custom Escrow.app"]
    XCTAssertEqual(recoveryKeyReaders(configured: configured), configured)
  }
}
