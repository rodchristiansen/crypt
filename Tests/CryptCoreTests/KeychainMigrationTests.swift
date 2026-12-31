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

  /// Teams by path, as the signature lookup would report them.
  private func readers(
    _ configured: [String], app: String?, checkin: String?, running: String?, checkinPresent: Bool
  ) -> [String] {
    recoveryKeyReaders(configured: configured, signingTeam: { path, identifier in
      switch path {
      case legacyCheckinPath:
        XCTAssertNil(identifier)
        XCTAssertTrue(checkinPresent, "A checkin that is gone has no signature to read")
        return checkin
      case managedEscrowAppPath:
        XCTAssertEqual(identifier, managedEscrowBundleID)
        return app
      default:
        XCTFail("Unexpected signing lookup")
        return nil
      }
    }, runningCodeTeam: { running }, fileExists: { $0 == legacyCheckinPath && checkinPresent })
  }

  func testAddsTheManagedBundleSignedByTheTeamGrantingAccess() throws {
    guard #available(macOS 14, *) else { throw XCTSkip("The Managed app requires macOS 14.") }
    let configured = [legacyCheckinPath, "/Applications/Custom Escrow.app"]
    XCTAssertEqual(
      readers(configured, app: "TEAM", checkin: nil, running: "TEAM", checkinPresent: false),
      configured + [managedEscrowAppPath])
  }

  func testAddsTheManagedBundleWhenCheckinSharesTheTeamToo() throws {
    guard #available(macOS 14, *) else { throw XCTSkip("The Managed app requires macOS 14.") }
    let configured = [legacyCheckinPath]
    XCTAssertEqual(
      readers(configured, app: "TEAM", checkin: "TEAM", running: "TEAM", checkinPresent: true),
      configured + [managedEscrowAppPath])
  }

  func testRefusesAManagedBundleFromAnotherValidTeam() {
    let configured = [legacyCheckinPath]
    XCTAssertEqual(readers(configured, app: "OTHER", checkin: nil, running: "TEAM", checkinPresent: false), configured)
  }

  func testRefusesWhenTheCodeGrantingAccessHasNoDeveloperIDTeam() {
    let configured = [legacyCheckinPath]
    XCTAssertEqual(readers(configured, app: "TEAM", checkin: nil, running: nil, checkinPresent: false), configured)
    XCTAssertEqual(readers(configured, app: "TEAM", checkin: "TEAM", running: nil, checkinPresent: true), configured)
  }

  func testRefusesWhenARemainingCheckinIsFromAThirdTeam() {
    let configured = [legacyCheckinPath]
    XCTAssertEqual(readers(configured, app: "TEAM", checkin: "THIRD", running: "TEAM", checkinPresent: true), configured)
  }

  func testRefusesWhenARemainingCheckinIsNotSigned() {
    let configured = [legacyCheckinPath]
    XCTAssertEqual(readers(configured, app: "TEAM", checkin: nil, running: "TEAM", checkinPresent: true), configured)
  }

  func testRefusesAManagedBundleWithoutADeveloperIDSignature() {
    let configured = [legacyCheckinPath]
    XCTAssertEqual(readers(configured, app: nil, checkin: nil, running: "TEAM", checkinPresent: false), configured)
  }

  func testAnUnsignedTestProcessNeverAddsTheManagedBundle() {
    // The real lookups: this test binary has no Developer ID team.
    XCTAssertEqual(recoveryKeyReaders(configured: [legacyCheckinPath]), [legacyCheckinPath])
  }

  func testPreservesExplicitManagedReaderWithoutDuplicatingIt() {
    let configured = [legacyCheckinPath, managedEscrowAppPath, "/Applications/Custom Escrow.app"]
    XCTAssertEqual(recoveryKeyReaders(configured: configured), configured)
  }
}
