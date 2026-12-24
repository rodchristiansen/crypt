import XCTest
@testable import CryptCore

/// A key an older version left in its output file, on a keychain-mode machine.
final class UnsentKeyTests: EscrowTestCase {
  func testSendsStoresReadsBackThenRemovesTheFile() async throws {
    try writePlist("OLD-KEY")
    let sent = try await escrow().run()
    XCTAssertTrue(sent)
    XCTAssertEqual(server.sent, ["OLD-KEY"])
    XCTAssertEqual(keys.stored, .key("OLD-KEY"))
    XCTAssertFalse(plistExists)
  }

  func testIgnoresTheEscrowIntervalForAKeyInAFile() async throws {
    try writePlist("OLD-KEY")
    prefs.values[.LastEscrow] = Date()
    _ = try await escrow().run()
    XCTAssertEqual(server.sent, ["OLD-KEY"])
  }

  func testSendsAtTheLoginWindowWithoutValidating() async throws {
    try writePlist("OLD-KEY")
    runner.keyValid = "false"
    _ = try await escrow(console: nil).run()
    XCTAssertEqual(server.sent, ["OLD-KEY"])
    XCTAssertFalse(runner.calls.contains { $0.contains("validaterecovery") })
  }

  func testKeepsTheFileWhenTheServerRefuses() async throws {
    try writePlist("OLD-KEY")
    server.error = CryptError(.escrowFailed, "refused")
    await assertFails()
    XCTAssertTrue(plistExists)
    XCTAssertEqual(keys.stored, .missing)
  }

  func testKeepsTheFileWhenTheKeychainRefusesTheKey() async throws {
    try writePlist("OLD-KEY")
    keys.addSucceeds = false
    server.rotationRequired = true
    prefs.values[.RemovePlist] = false
    await assertFails()
    XCTAssertTrue(plistExists)
    XCTAssertEqual(prefs.values[.LastEscrow] as? Date, Date(timeIntervalSince1970: 0))
  }

  func testKeepsTheFileWhenTheKeyCannotBeReadBack() async throws {
    for answer in [StoredKey.unavailable, .missing, .key("SOMETHING-ELSE")] {
      try writePlist("OLD-KEY")
      keys.stored = .missing
      keys.added = []
      keys.readBack = answer
      await assertFails()
      XCTAssertTrue(plistExists, "\(answer)")
    }
  }

  func testDoesNotReplaceAKeyThatAppearedWhileSending() async throws {
    try writePlist("OLD-KEY")
    let keys = keys
    let subject = Escrow(runner: runner, keys: keys, settings: prefs.settings,
                         send: { _ in keys.stored = .key("NEW-KEY"); return CheckinResponse(rotationRequired: false) },
                         consoleUser: { "student" }, launch: { _, _ in true }, keyFileOwner: getuid())
    do { _ = try await subject.run(); XCTFail("should fail") } catch {}
    XCTAssertEqual(keys.stored, .key("NEW-KEY"))
    XCTAssertTrue(plistExists)
  }

  func testFinishesAnInterruptedMoveByRemovingTheSpareCopy() async throws {
    try writePlist("SAME-KEY")
    keys.stored = .key("SAME-KEY")
    _ = try await escrow().run()
    XCTAssertFalse(plistExists)
  }

  func testTheKeychainWinsAndADifferentFileIsKept() async throws {
    try writePlist("OLD-KEY")
    keys.stored = .key("NEW-KEY")
    _ = try await escrow().run()
    XCTAssertEqual(server.sent, ["NEW-KEY"])
    XCTAssertTrue(plistExists)
  }

  func testLeavesEverythingAloneWhenTheKeychainCannotBeRead() async throws {
    try writePlist("OLD-KEY")
    keys.stored = .unavailable
    let sent = try await escrow().run()
    XCTAssertFalse(sent)
    XCTAssertTrue(server.sent.isEmpty)
    XCTAssertTrue(plistExists)
  }

  func testSetsAsideAKeyThatNoLongerUnlocksTheDisk() async throws {
    try writePlist("DEAD-KEY")
    runner.keyValid = "false"
    _ = try await escrow().run()
    XCTAssertTrue(server.sent.isEmpty)
    XCTAssertFalse(plistExists)
    let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
    XCTAssertEqual(names.filter { $0.hasPrefix("crypt_output.plist.invalid-") }.count, 1)
  }

  func testRemovingTheKeyAlsoRemovesItsSpareCopy() throws {
    try writePlist("SAME-KEY")
    keys.stored = .key("SAME-KEY")
    try escrow().removeKey(useKeychain: true, outputPath: plist)
    XCTAssertFalse(plistExists)
    XCTAssertEqual(keys.stored, .missing)
  }

  func testTrustsOnlyAPlainFileThatOnlyItsOwnerCanWrite() throws {
    try writePlist("KEY")
    XCTAssertEqual(readKeyFile(atPath: plist, owner: getuid())?.key, "KEY")
    XCTAssertNil(readKeyFile(atPath: plist, owner: getuid() + 1)?.key)

    for mode in [0o620, 0o602] {
      try writePlist("KEY", mode: mode)
      XCTAssertNil(readKeyFile(atPath: plist, owner: getuid())?.key, String(mode, radix: 8))
    }

    try writePlist("KEY")
    let symlink = plist + ".symlink"
    try FileManager.default.createSymbolicLink(atPath: symlink, withDestinationPath: plist)
    XCTAssertNil(readKeyFile(atPath: symlink, owner: getuid())?.key)
    try FileManager.default.linkItem(atPath: plist, toPath: plist + ".hardlink")
    XCTAssertNil(readKeyFile(atPath: plist, owner: getuid())?.key)
    XCTAssertNil(readKeyFile(atPath: directory.path, owner: getuid())?.key)
  }

  private func assertFails(file: StaticString = #filePath, line: UInt = #line) async {
    do {
      _ = try await escrow().run()
      XCTFail("the run should have failed", file: file, line: line)
    } catch {}
  }
}
