import XCTest
@testable import CryptCore

/// What the login plugin does with keys, without fdesetup or the keychain.
final class PluginKeyTests: EscrowTestCase {
  private func decide(_ presence: KeyPresence, user: String = "student", keychain: Bool = true,
                      removePlist: Bool = true, rotate: Bool = true, generate: Bool = false,
                      rotated: Bool = false) -> Bool {
    shouldGenerateKey(presence: presence, username: user, useKeychain: keychain, removePlist: removePlist,
                      rotateUsedKey: rotate, generateNewKey: generate, rotatedKey: rotated)
  }

  func testRemovePlistOnlyLimitsFileMode() {
    XCTAssertTrue(decide(.missing))
    XCTAssertTrue(decide(.missing, rotated: true))
    XCTAssertFalse(decide(.missing, keychain: false))
    XCTAssertTrue(decide(.missing, keychain: false, removePlist: false))
    XCTAssertFalse(decide(.missing, keychain: false, removePlist: false, rotated: true))
  }

  func testMakesNoKeyWhenOneIsHeldOrCannotBeRuledOut() {
    XCTAssertFalse(decide(.held))
    XCTAssertFalse(decide(.unknown))
    XCTAssertFalse(decide(.missing, rotate: false))
    XCTAssertFalse(decide(.missing, user: "root"))
    XCTAssertFalse(decide(.missing, user: "_mbsetupuser"))
    XCTAssertTrue(decide(.held, generate: true))
    XCTAssertFalse(decide(.held, generate: true, rotated: true))
  }

  func testAKeyWaitingInTheFileCountsAsHeld() throws {
    func presence(_ found: KeyPresence) -> KeyPresence {
      keyPresence(useKeychain: true, outputPath: plist, owner: getuid(), keychainDate: nil,
                  accepts: { _ in false }) { found }
    }
    XCTAssertEqual(presence(.missing), .missing)
    try writePlist("OLD-KEY")
    XCTAssertEqual(presence(.missing), .held)
    XCTAssertEqual(presence(.unknown), .unknown)
  }

  func testASlowCommandIsNotWaitedForNorKilled() {
    let later = expectation(description: "the command finishes on its own")
    let started = Date()
    let finished = runBounded("/bin/sleep", ["1"], timeout: 0.1) { status, _, _ in
      XCTAssertEqual(status, 0)
      later.fulfill()
    }
    XCTAssertFalse(finished)
    XCTAssertLessThan(Date().timeIntervalSince(started), 0.9)
    wait(for: [later], timeout: 10)
  }

  func testACommandThatIgnoresItsInputOrCannotStartDoesNotCrash() {
    XCTAssertTrue(runBounded("/usr/bin/false", [], stdin: Data(count: 1_000_000), timeout: 10) { status, _, _ in
      XCTAssertEqual(status, 1)
    })
    XCTAssertTrue(runBounded("/nonexistent", [], timeout: 1) { status, _, _ in
      XCTAssertEqual(status, -1)
    })
  }

  func testAKeyTheKeychainRefusesIsKeptForTheCheckin() async throws {
    let kept = keepRecoveryKey(["RecoveryKey": "NEW-KEY"], key: "NEW-KEY", useKeychain: true,
                               filepath: plist) { _ in false }
    XCTAssertTrue(kept)
    XCTAssertEqual(readKeyFile(atPath: plist, owner: getuid())?.key, "NEW-KEY")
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
