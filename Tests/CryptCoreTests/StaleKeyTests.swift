import XCTest
@testable import CryptCore

/// A file older than a key the keychain has held must not come back.
final class StaleKeyTests: EscrowTestCase {
  private var asideCount: Int {
    let names = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
    return names.filter { $0.contains(".invalid-") }.count
  }

  private func presence(accepts: Bool) -> KeyPresence {
    keyPresence(useKeychain: true, outputPath: plist, owner: getuid(),
                keychainDate: prefs.values[.KeychainKeyDate] as? Date,
                accepts: { _ in accepts }) { .missing }
  }

  func testRemovingTheKeyRenamesAnOlderFileAndTheLoginWindowSendsNothing() async throws {
    try writePlist("OLDER-KEY")
    keys.stored = .key("KEY")
    try escrow().removeKey(useKeychain: true, outputPath: plist)
    XCTAssertFalse(plistExists)
    XCTAssertEqual(asideCount, 1)

    let sent = try await escrow(console: nil).run()
    XCTAssertFalse(sent)
    XCTAssertTrue(server.sent.isEmpty)
    XCTAssertEqual(keys.stored, .missing)
    XCTAssertEqual(presence(accepts: true), .missing)
  }

  func testAFileThatCouldNotBeRenamedNeedsAPlainYes() async throws {
    try writePlist("OLDER-KEY")
    keys.stored = .key("KEY")
    try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: directory.path)
    defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path) }
    try escrow().removeKey(useKeychain: true, outputPath: plist)
    XCTAssertTrue(plistExists)

    for answer in ["false", "Error: unavailable"] {
      runner.keyValid = answer
      let sent = try await escrow(console: nil).run()
      XCTAssertFalse(sent, answer)
    }
    XCTAssertTrue(server.sent.isEmpty)
    XCTAssertEqual(presence(accepts: false), .missing)

    runner.keyValid = "true"
    _ = try await escrow(console: nil).run()
    XCTAssertEqual(server.sent, ["OLDER-KEY"])
    XCTAssertEqual(presence(accepts: true), .held)
  }

  func testSendingAKeychainKeyIsRemembered() async throws {
    keys.stored = .key("KEY")
    _ = try await escrow().run()
    keys.stored = .missing
    try writePlist("OLDER-KEY")
    runner.keyValid = "Error: unavailable"
    _ = try await escrow(console: nil).run()
    XCTAssertEqual(server.sent, ["KEY"])
  }

  func testAMacThatNeverHadAKeychainKeyStillSendsAtTheLoginWindow() async throws {
    try writePlist("OLD-KEY")
    XCTAssertEqual(presence(accepts: false), .held)
    _ = try await escrow(console: nil).run()
    XCTAssertEqual(server.sent, ["OLD-KEY"])
  }

  func testAKeyTheKeychainRefusedSurvivesRemovalAndIsSent() async throws {
    prefs.values[.KeychainKeyDate] = Date(timeIntervalSinceNow: -3600)
    keys.stored = .key("REPLACED-KEY")
    XCTAssertTrue(keepRecoveryKey(["RecoveryKey": "NEW-KEY"], key: "NEW-KEY", useKeychain: true,
                                  filepath: plist) { _ in false })
    try escrow().removeKey(useKeychain: true, outputPath: plist)
    XCTAssertTrue(plistExists)
    XCTAssertEqual(presence(accepts: false), .held)
    _ = try await escrow(console: nil).run()
    XCTAssertEqual(server.sent, ["NEW-KEY"])
  }

  func testARefusedKeyOlderThanTheKeychainKeyIsNotCurrent() throws {
    XCTAssertTrue(keepRecoveryKey(["RecoveryKey": "FIRST"], key: "FIRST", useKeychain: true,
                                  filepath: plist) { _ in false })
    prefs.values[.KeychainKeyDate] = Date(timeIntervalSinceNow: 60)
    XCTAssertEqual(presence(accepts: false), .missing)
  }
}
