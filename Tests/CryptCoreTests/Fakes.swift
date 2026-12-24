import XCTest
@testable import CryptCore

/// In-memory stand-ins, so no test reaches the keychain, fdesetup, the
/// preferences or a server.
final class FakeKeys: RecoveryKeyStoring, @unchecked Sendable {
  var stored: StoredKey = .missing
  var addSucceeds = true
  var readBack: StoredKey?
  var added: [String] = []

  func lookup() -> StoredKey {
    if !added.isEmpty, let readBack { return readBack }
    return stored
  }

  func add(_ key: String) -> Bool {
    guard addSucceeds, stored == .missing else { return false }
    added.append(key)
    stored = .key(key)
    return true
  }

  func remove() -> Bool {
    stored = .missing
    return true
  }
}

final class FakePrefs: @unchecked Sendable {
  var values: [Preference: Any] = Preference.defaultPreferences

  var settings: Settings {
    Settings(get: { self.values[$0] }, set: { self.values[$0] = $1; return true })
  }
}

final class FakeRunner: CommandRunning, @unchecked Sendable {
  var keyValid = "true"
  var fileVault = "FileVault is On."
  var calls: [[String]] = []
  var launches = true

  func run(_ path: String, _ arguments: [String], stdin: Data?) throws -> CommandResult {
    calls.append([path] + arguments)
    let output: String
    switch arguments.first {
    case "validaterecovery": output = keyValid
    case "status": output = fileVault
    case "list": output = "student,0000\n"
    default: output = ""
    }
    return CommandResult(status: 0, standardOutput: Data(output.utf8), standardError: Data())
  }
}

final class FakeServer: @unchecked Sendable {
  var error: Error?
  var rotationRequired = false
  var sent: [String] = []

  func send(_ data: CryptData) async throws -> CheckinResponse {
    sent.append(data.recoveryKey)
    if let error { throw error }
    return CheckinResponse(rotationRequired: rotationRequired)
  }
}

/// A temporary directory holding the fakes for one test.
class EscrowTestCase: XCTestCase {
  let keys = FakeKeys()
  let prefs = FakePrefs()
  let runner = FakeRunner()
  let server = FakeServer()
  var directory = URL(fileURLWithPath: "/")
  var plist = ""

  override func setUpWithError() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    plist = directory.appendingPathComponent("crypt_output.plist").path
    prefs.values[.OutputPath] = plist
    prefs.values[.ManageAuthMechs] = false
  }

  override func tearDownWithError() throws {
    try? FileManager.default.removeItem(at: directory)
  }

  func escrow(console: String? = "student", owner: uid_t = getuid()) -> Escrow {
    Escrow(runner: runner, keys: keys, settings: prefs.settings,
           send: { [server] in try await server.send($0) },
           consoleUser: { console },
           launch: { [runner] in runner.calls.append([$0] + $1); return runner.launches },
           keyFileOwner: owner)
  }

  func writePlist(_ key: String, mode: Int = 0o600, path: String? = nil) throws {
    let target = path ?? plist
    try CryptData(recoveryKey: key).write(to: target)
    try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: target)
  }

  var plistExists: Bool { FileManager.default.fileExists(atPath: plist) }
}
