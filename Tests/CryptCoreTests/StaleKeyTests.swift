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
      prefs.values[.LastValidation] = nil
      let sent = try await escrow(console: nil).run()
      XCTAssertFalse(sent, answer)
    }
    XCTAssertTrue(server.sent.isEmpty)
    XCTAssertEqual(presence(accepts: false), .missing)

    runner.keyValid = "true"
    prefs.values[.LastValidation] = nil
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

  func testOutputNobodyStoredIsClaimedAndSent() async throws {
    prefs.values[.KeychainKeyDate] = Date(timeIntervalSinceNow: -3600)
    try writePlist("OLDER-KEY")
    try writePlist("UNCLAIMED-KEY", path: plist + ".pending-1")
    FileManager.default.createFile(atPath: plist + ".pending-2", contents: Data("<?xml".utf8))

    _ = try await escrow(console: nil).run()
    XCTAssertEqual(server.sent, ["UNCLAIMED-KEY"])
    XCTAssertEqual(keys.stored, .key("UNCLAIMED-KEY"))
    XCTAssertEqual(asideCount, 1)
    XCTAssertFalse(FileManager.default.fileExists(atPath: plist + ".pending-1"))
    XCTAssertTrue(FileManager.default.fileExists(atPath: plist + ".pending-2"))
  }

  func testCapturedOutputLandsInARootOnlyFileAfterTheWaitEnds() throws {
    let capture = plist + ".pending-x"
    let later = expectation(description: "finished")
    let finished = runBounded("/bin/sh", ["-c", "sleep 1; cat; ps -o pgid= -p $$ >&2"], stdin: Data("key".utf8),
                              timeout: 0.1, capture: capture) { status, output, group in
      XCTAssertEqual(status, 0)
      XCTAssertEqual(output, Data("key".utf8))
      // Its own process group, so ending the parent's group leaves it running.
      let childGroup = Int32(String(decoding: group, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
      XCTAssertNotEqual(childGroup, getpgrp())
      later.fulfill()
    }
    XCTAssertFalse(finished)
    wait(for: [later], timeout: 10)
    XCTAssertEqual(FileManager.default.contents(atPath: capture), Data("key".utf8))
    let mode = try FileManager.default.attributesOfItem(atPath: capture)[.posixPermissions] as? Int
    XCTAssertEqual(mode, 0o600)
  }

  func testACommandWithNowhereToWriteIsNotRun() {
    let marker = directory.appendingPathComponent("ran").path
    XCTAssertTrue(runBounded("/usr/bin/touch", [marker], timeout: 5, capture: "/nonexistent/out") { status, _, _ in
      XCTAssertEqual(status, -1)
    })
    XCTAssertFalse(FileManager.default.fileExists(atPath: marker))
  }
}
