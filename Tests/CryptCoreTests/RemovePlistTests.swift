import XCTest
@testable import CryptCore

/// RemovePlist must not switch off anything that concerns a key held in the
/// keychain.
final class RemovePlistTests: EscrowTestCase {
  override func setUpWithError() throws {
    try super.setUpWithError()
    keys.stored = .key("KEY")
    prefs.values[.RemovePlist] = true
    prefs.values[.PostRunCommand] = "/usr/bin/true"
    prefs.values[.LastEscrow] = Date(timeIntervalSinceNow: -86400)
  }

  private var postRuns: Int { runner.calls.filter { $0.first == "/usr/bin/true" }.count }

  func testRemovesAKeyTheServerAsksToRotate() async throws {
    server.rotationRequired = true
    _ = try await escrow().run()
    XCTAssertEqual(keys.stored, .missing)
    XCTAssertEqual(postRuns, 1)
  }

  func testRunsNoPostRunCommandWithoutARotation() async throws {
    _ = try await escrow().run()
    XCTAssertEqual(keys.stored, .key("KEY"))
    XCTAssertEqual(postRuns, 0)
  }

  func testRemovesAKeyThatNoLongerUnlocksTheDisk() async throws {
    runner.keyValid = "false"
    do { _ = try await escrow().run(); XCTFail("should fail") } catch {}
    XCTAssertEqual(keys.stored, .missing)
    XCTAssertTrue(server.sent.isEmpty)
    XCTAssertEqual(postRuns, 1)
  }

  func testSendsAKeyTheServerHasNotHadBeforeJudgingIt() async throws {
    prefs.values[.LastEscrow] = Date(timeIntervalSince1970: 0)
    runner.keyValid = "false"
    _ = try await escrow().run()
    XCTAssertEqual(server.sent, ["KEY"])
    XCTAssertEqual(keys.stored, .key("KEY"))
  }

  func testStillSendsWhenTheKeyCannotBeChecked() async throws {
    runner.keyValid = "Error: could not validate"
    _ = try await escrow().run()
    XCTAssertEqual(server.sent, ["KEY"])
    XCTAssertEqual(keys.stored, .key("KEY"))
  }

  func testKeepsTheKeyWhenFileVaultIsNotFullyOn() async throws {
    runner.keyValid = "false"
    runner.fileVault = "FileVault is Off."
    _ = try await escrow().run()
    XCTAssertEqual(keys.stored, .key("KEY"))
  }

  func testARotatedKeyIsNotBroughtBackFromAFile() async throws {
    try writePlist("KEY")
    server.rotationRequired = true
    _ = try await escrow().run()
    XCTAssertFalse(plistExists)
    XCTAssertEqual(keys.stored, .missing)
  }

  func testFileModeStillDoesNotRotateWhenTheFileIsToBeRemoved() async throws {
    prefs.values[.StoreRecoveryKeyInKeychain] = false
    try writePlist("KEY")
    server.rotationRequired = true
    runner.keyValid = "false"
    _ = try await escrow().run()
    XCTAssertEqual(server.sent, ["KEY"])
    XCTAssertFalse(plistExists)
    XCTAssertFalse(runner.calls.contains { $0.contains("validaterecovery") })
  }
}
