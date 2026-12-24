import XCTest
@testable import CryptCore

/// A 401 or 403 from the server.
final class RefusalTests: EscrowTestCase {
  override func setUpWithError() throws {
    try super.setUpWithError()
    keys.stored = .key("SECRET-RECOVERY-KEY")
    prefs.values[.ServerURL] = "https://crypt.example.com"
  }

  func testIsNotRetriedAndItsBodyIsNotRepeated() async throws {
    for status in [401, 403] {
      let http = try TestHTTPServer(responses: [(status: status, body: "SECRET-BODY")])
      http.start()
      defer { http.stop() }
      let client = ServerClient(configuration: ServerConfiguration(url: http.baseURL, apiKey: "SECRET-TOKEN"))
      do {
        _ = try await client.escrow(CryptData(recoveryKey: "SECRET-RECOVERY-KEY"))
        XCTFail("should be refused")
      } catch let refusal as ServerRefused {
        XCTAssertEqual(refusal.status, status)
        XCTAssertFalse("\(refusal)".contains("SECRET"))
        XCTAssertTrue("\(refusal)".contains("APIKey may be missing"))
      }
      XCTAssertEqual(http.requests.count, 1)
    }
  }

  func testWaitsLongerEachTimeUpToSixHours() async throws {
    server.error = ServerRefused(status: 401)
    var waits: [Int] = []
    for _ in 0..<7 {
      prefs.values[.RefusedUntil] = Date(timeIntervalSince1970: 0)
      let message = await failure()
      XCTAssertFalse(message.contains("SECRET"), message)
      let until = try XCTUnwrap(prefs.values[.RefusedUntil] as? Date)
      waits.append(Int((until.timeIntervalSinceNow / 60).rounded()))
    }
    XCTAssertEqual(waits, [30, 60, 120, 240, 360, 360, 360])
  }

  func testSendsNothingWhileWaiting() async throws {
    server.error = ServerRefused(status: 403)
    _ = await failure()
    let sent = try await escrow().run()
    XCTAssertFalse(sent)
    XCTAssertEqual(server.sent.count, 1)
    XCTAssertEqual(keys.stored, .key("SECRET-RECOVERY-KEY"))
  }

  func testAKeyInAFileSurvivesARefusal() async throws {
    keys.stored = .missing
    try writePlist("OLD-KEY")
    server.error = ServerRefused(status: 401)
    _ = await failure()
    _ = try await escrow().run()
    XCTAssertTrue(plistExists)
    XCTAssertEqual(server.sent.count, 1)
  }

  func testAddingAnAPIKeyEndsTheWaitAndSuccessClearsIt() async throws {
    server.error = ServerRefused(status: 401)
    _ = await failure()
    server.error = nil
    prefs.values[.APIKey] = "SECRET-TOKEN"
    let sent = try await escrow().run()
    XCTAssertTrue(sent)
    XCTAssertEqual(prefs.values[.RefusedCount] as? Int, 0)
    XCTAssertFalse((prefs.values[.RefusedSetup] as? String ?? "").contains("SECRET"))
  }

  func testAClockMovedBackDoesNotStretchTheWait() async throws {
    server.error = ServerRefused(status: 401)
    _ = await failure()
    prefs.values[.RefusedUntil] = Date().addingTimeInterval(30 * 86400)
    XCTAssertFalse(escrow().backingOff())
  }

  private func failure() async -> String {
    do {
      _ = try await escrow().run()
      XCTFail("should fail")
      return ""
    } catch {
      return "\(error)"
    }
  }
}
