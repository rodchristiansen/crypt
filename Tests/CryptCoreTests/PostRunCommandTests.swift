import XCTest
@testable import CryptCore

/// The command run after a key is removed, and how often keys are validated.
final class PostRunCommandTests: EscrowTestCase {
  override func setUpWithError() throws {
    try super.setUpWithError()
    keys.stored = .key("KEY")
    server.rotationRequired = true
  }

  private func launched(_ command: Any) async throws -> [[String]] {
    keys.stored = .key("KEY")
    runner.calls = []
    prefs.values[.LastEscrow] = Date(timeIntervalSince1970: 0)
    prefs.values[.PostRunCommand] = command
    let sent = try await escrow().run()
    XCTAssertTrue(sent)
    XCTAssertEqual(keys.stored, .missing)
    return runner.calls.filter { $0.first != "/usr/bin/fdesetup" }
  }

  func testAPathIsGivenTheOutputPath() async throws {
    for command: Any in ["/usr/bin/true", ["/usr/bin/true"]] {
      let calls = try await launched(command)
      XCTAssertEqual(calls, [["/usr/bin/true", plist]])
    }
  }

  func testAnArrayIsAProgramAndItsArguments() async throws {
    let calls = try await launched(["/usr/bin/true", "--auto", "two words"])
    XCTAssertEqual(calls, [["/usr/bin/true", "--auto", "two words"]])
  }

  func testAPathWithSpacesRunsAndALineWithArgumentsIsSkipped() async throws {
    let spaced = directory.appendingPathComponent("post run").path
    FileManager.default.createFile(atPath: spaced, contents: Data(), attributes: [.posixPermissions: 0o700])
    let calls = try await launched(spaced)
    XCTAssertEqual(calls, [[spaced, plist]])
    for command: Any in ["/usr/bin/true --auto", "true", "/usr/bin", "", [String]()] {
      let skipped = try await launched(command)
      XCTAssertEqual(skipped, [], "\(command)")
    }
  }

  func testAFailureToStartChangesNothing() async throws {
    runner.launches = false
    _ = try await launched("/usr/bin/true")
  }

  func testADetachedCommandIsNotWaitedForAndHasItsOwnSession() throws {
    let result = directory.appendingPathComponent("group").path
    let started = Date()
    XCTAssertTrue(launchDetached("/bin/sh", ["-c", "sleep 1; ps -o pgid= -p $$ > \"$0.part\" && mv \"$0.part\" \"$0\"", result]))
    XCTAssertLessThan(Date().timeIntervalSince(started), 0.9)
    let done = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in FileManager.default.fileExists(atPath: result) },
                                         object: nil)
    wait(for: [done], timeout: 10)
    let group = try String(contentsOfFile: result, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    XCTAssertNotEqual(Int32(group), getpgrp())
    XCTAssertFalse(launchDetached("/nonexistent", []))
  }

  func testValidatesOncePerIntervalWhileTheServerIsDown() async throws {
    server.error = CryptError(.serverUnreachable, "down")
    prefs.values[.LastEscrow] = Date(timeIntervalSinceNow: -7200)
    func run() async -> Int {
      _ = try? await escrow().run()
      return runner.calls.filter { $0.contains("validaterecovery") }.count
    }
    var count = await run()
    XCTAssertEqual(count, 1)
    count = await run()
    XCTAssertEqual(count, 1)
    prefs.values[.LastValidation] = Date(timeIntervalSinceNow: -3700)
    count = await run()
    XCTAssertEqual(count, 2)
  }

  func testDoesNotValidateBeforeACheckinIsDue() async throws {
    prefs.values[.LastEscrow] = Date(timeIntervalSinceNow: -60)
    _ = try await escrow().run()
    XCTAssertFalse(runner.calls.contains { $0.contains("validaterecovery") })
  }
}
