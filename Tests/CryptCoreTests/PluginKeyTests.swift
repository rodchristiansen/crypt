import XCTest
@testable import CryptCore

/// What the login plugin does with keys, without fdesetup or the keychain.
final class PluginKeyTests: EscrowTestCase {
  func testAKeyTheKeychainRefusesIsKeptForTheCheckin() async throws {
    let kept = keepRecoveryKey(["RecoveryKey": "NEW-KEY"], key: "NEW-KEY", useKeychain: true,
                               filepath: plist) { _ in false }
    XCTAssertTrue(kept)
    XCTAssertEqual(trustedRecoveryKey(atPath: plist, owner: getuid()), "NEW-KEY")
    let mode = try FileManager.default.attributesOfItem(atPath: plist)[.posixPermissions] as? Int
    XCTAssertEqual(mode, 0o600)

    _ = try await escrow().run()
    XCTAssertEqual(server.sent, ["NEW-KEY"])
    XCTAssertEqual(keys.stored, .key("NEW-KEY"))
    XCTAssertFalse(plistExists)
  }

  func testAKeyTheKeychainTakesLeavesNoFile() {
    XCTAssertTrue(keepRecoveryKey([:], key: "KEY", useKeychain: true, filepath: plist) { _ in true })
    XCTAssertFalse(plistExists)
  }

  func testReportsFailureWhenNeitherPlaceTakesTheKey() {
    XCTAssertFalse(keepRecoveryKey([:], key: "KEY", useKeychain: true,
                                   filepath: "/nonexistent/key.plist") { _ in false })
  }
}
