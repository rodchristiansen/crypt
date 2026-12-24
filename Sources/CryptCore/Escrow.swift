/*
 Crypt

 Copyright 2025 The Crypt Project.

 Licensed under the Apache License, Version 2.0 (the "License").
 See LICENSE for the full text.
 */
import Foundation

/// The check-in: work out whether the machine has a recovery key that the
/// server has not seen recently, and send it.
public struct Escrow: Sendable {
  let runner: CommandRunning
  let keys: RecoveryKeyStoring
  let settings: Settings
  let send: @Sendable (CryptData) async throws -> CheckinResponse
  let consoleUser: @Sendable () -> String?
  /// Starts the post-run command without waiting for it.
  let launch: @Sendable (String, [String]) -> Bool
  /// Who must own a key file for it to be believed. Root, except in tests.
  let keyFileOwner: uid_t

  public init(runner: CommandRunning = SystemCommandRunner()) {
    self.init(runner: runner, keys: SystemKeyStore(), settings: .live,
              send: { try await Escrow.post($0) },
              consoleUser: { DeviceInfo.consoleUser }, launch: launchDetached, keyFileOwner: 0)
  }

  init(runner: CommandRunning, keys: RecoveryKeyStoring, settings: Settings,
       send: @escaping @Sendable (CryptData) async throws -> CheckinResponse,
       consoleUser: @escaping @Sendable () -> String?,
       launch: @escaping @Sendable (String, [String]) -> Bool, keyFileOwner: uid_t) {
    self.runner = runner
    self.keys = keys
    self.settings = settings
    self.send = send
    self.consoleUser = consoleUser
    self.launch = launch
    self.keyFileOwner = keyFileOwner
  }

  // MARK: - Entry point

  /// Runs one check-in. Returns whether a key was actually escrowed.
  @discardableResult
  public func run() async throws -> Bool {
    if settings.bool(.ManageAuthMechs) {
      try AuthMechs.ensure(runner: runner)
    }

    let useKeychain = settings.bool(.StoreRecoveryKeyInKeychain)
    let removePlist = settings.bool(.RemovePlist)
    let outputPath = settings.string(.OutputPath)
    let rotateUsedKey = settings.bool(.RotateUsedKey)
    let validateKey = settings.bool(.ValidateKey)

    try Task.checkCancellation()
    claimPendingKeys(outputPath: outputPath, owner: keyFileOwner)
    // RemovePlist is about the output file; a keychain key is checked either way.
    if rotateUsedKey && validateKey && (useKeychain || !removePlist) {
      try rotateInvalidKey(outputPath: outputPath, useKeychain: useKeychain)
    }

    var data: CryptData
    var fromKeyFile = false
    if useKeychain {
      cryptLog(.info, escrowLog, "Configured to read the recovery key from the keychain")
      switch keys.lookup() {
      case let .key(key):
        _ = noteKeychainHeld()
        data = try buildCryptData()
        data.recoveryKey = key
      case .missing:
        guard let key = unsentKey(at: outputPath) else { return nothingToEscrow() }
        data = try buildCryptData()
        data.recoveryKey = key
        // The interval describes keychain keys; this one has not been sent from here.
        data.lastRun = nil
        fromKeyFile = true
      case .unavailable:
        cryptLog(.error, escrowLog, "The keychain could not be read, leaving every copy of the key alone")
        return false
      }
    } else {
      guard let stored = try loadCryptData(useKeychain: false, outputPath: outputPath) else {
        return nothingToEscrow()
      }
      data = stored
    }

    guard escrowRequired(lastRun: data.lastRun), !backingOff() else { return false }

    let response: CheckinResponse
    do {
      response = try await sendKey(data)
    } catch let refusal as ServerRefused {
      let minutes = Int(recordRefusal() / 60)
      throw CryptError(.escrowFailed, "\(refusal). Next attempt in \(minutes) minutes")
    }
    if settings.int(.RefusedCount) > 0 { _ = settings.set(.RefusedCount, 0) }
    if fromKeyFile {
      // Before any cancellation check or rotation: the file goes only once the
      // keychain has the key.
      try adopt(data.recoveryKey, from: outputPath)
    } else if useKeychain {
      removeDuplicate(of: data.recoveryKey, at: outputPath)
    }
    try Task.checkCancellation()
    let keyRotated = try handleServerRotation(response,
                                              useKeychain: useKeychain,
                                              outputPath: outputPath)

    if useKeychain {
      if !keyRotated {
        _ = settings.set(.LastEscrow, Date())
      }
      return true
    }

    if !keyRotated {
      data.lastRun = Date()
      data.escrowSuccess = true
      try data.write(to: outputPath)
    }

    if removePlist {
      try? FileManager.default.removeItem(atPath: outputPath)
    }

    return true
  }

  private func nothingToEscrow() -> Bool {
    cryptLog(.info, escrowLog, "No recovery key is held on this machine, nothing to escrow")
    return false
  }

  // MARK: - A key left in a file

  /// A key waiting in the output file, when it is safe to send and adopt.
  func unsentKey(at path: String) -> String? {
    guard let file = readKeyFile(atPath: path, owner: keyFileOwner) else { return nil }
    let current = file.isCurrent(keychainDate: settings.get(.KeychainKeyDate) as? Date)
    let skip = (current && consoleUser() == nil) || !validationDue()
    let verdict = skip ? nil : try? validateNow(file.key)
    // Validation is unreliable at the login window, so a no only counts with a user logged in.
    if verdict == false, consoleUser() != nil, fileVaultIsOn() {
      cryptLog(.warning, escrowLog, "The key in \(path) no longer unlocks the disk")
      setAsideKeyFile(path)
      return nil
    }
    // A file that may be older than a removed key needs a plain yes.
    guard current || verdict == true else {
      cryptLog(.info, escrowLog, "The key in \(path) may be an old one and is not confirmed, not sending it")
      return nil
    }
    cryptLog(.info, escrowLog, "The keychain holds no key, using the one in \(path)")
    return file.key
  }

  /// Records that the keychain has held a key, after which a file is only
  /// believed with proof. The date is not known here, so the oldest is used.
  func noteKeychainHeld() -> Bool {
    if settings.get(.KeychainKeyDate) != nil { return true }
    return settings.set(.KeychainKeyDate, Date(timeIntervalSince1970: 1))
  }

  /// Moves a key the server has accepted into the keychain, then removes the file.
  func adopt(_ key: String, from path: String) throws {
    guard keys.add(key), keys.lookup() == .key(key) else {
      throw CryptError(.generalError, "the server has the key but the keychain did not keep it, \(path) is kept")
    }
    _ = noteKeychainHeld()
    removeKeyFile(path)
  }

  /// A file holding the key just sent from the keychain is a spare copy. A file
  /// holding any other key is left alone.
  func removeDuplicate(of key: String, at path: String) {
    guard let other = readKeyFile(atPath: path, owner: keyFileOwner)?.key else { return }
    if other == key {
      removeKeyFile(path)
    } else {
      cryptLog(.info, escrowLog, "\(path) holds a different key from the keychain, leaving it")
    }
  }

  /// Clears the output file before the keychain key goes: a copy is deleted, an
  /// older key is renamed, and a newer one the keychain refused stays to be sent.
  private func retireKeyFile(_ path: String, removing key: String) {
    guard let file = readKeyFile(atPath: path, owner: keyFileOwner) else { return }
    if file.key == key {
      removeKeyFile(path)
    } else if !file.isCurrent(keychainDate: settings.get(.KeychainKeyDate) as? Date) {
      setAsideKeyFile(path)
    }
  }

  private func removeKeyFile(_ path: String) {
    do {
      try FileManager.default.removeItem(atPath: path)
      cryptLog(.info, escrowLog, "Removed \(path), the keychain holds the key")
    } catch {
      cryptLog(.error, escrowLog, "Could not remove \(path): \(error.localizedDescription)")
    }
  }

  func fileVaultIsOn() -> Bool {
    guard let status = try? runner.check("/usr/bin/fdesetup", ["status"]) else { return false }
    return status.contains("FileVault is On.") && !status.contains("Decryption in progress")
  }

  // MARK: - Gathering the key

  /// Builds the record to escrow, either from the keychain plus live system
  /// information, or from the plist fdesetup wrote.
  public func loadCryptData(useKeychain: Bool, outputPath: String) throws -> CryptData? {
    if useKeychain {
      guard case let .key(key) = keys.lookup() else { return nil }
      var data = try buildCryptData()
      data.recoveryKey = key
      return data
    }

    guard FileManager.default.fileExists(atPath: outputPath) else { return nil }
    return try CryptData.read(from: outputPath)
  }

  /// The system information that accompanies a key held in the keychain, where
  /// there is no plist to read it from.
  func buildCryptData() throws -> CryptData {
    var data = CryptData()
    data.serialNumber = DeviceInfo.serialNumber
    data.hardwareUUID = DeviceInfo.hardwareUUID

    var user = consoleUser() ?? ""
    if user.isEmpty || DeviceInfo.neverEnabledUsers.contains(user) {
      user = try enabledUser()
    }
    data.enabledUser = user

    let lastEscrow = settings.date(.LastEscrow)
    if lastEscrow.timeIntervalSince1970 > 0 {
      data.lastRun = lastEscrow
    }
    return data
  }

  /// The first FileVault-enabled user that is not on the skip list.
  public func enabledUser() throws -> String {
    let skip = Set(settings.array(.SkipUsers)).union(DeviceInfo.neverEnabledUsers)
    let listed = try runner.check("/usr/bin/fdesetup", ["list"])
    for line in listed.split(separator: "\n") {
      let user = line.split(separator: ",").first.map(String.init)?
        .trimmingCharacters(in: .whitespaces) ?? ""
      if !user.isEmpty, !skip.contains(user) { return user }
    }
    return ""
  }

  // MARK: - Interval

  /// Whether enough time has passed since the last successful escrow.
  func escrowRequired(lastRun: Date?, now: Date = Date()) -> Bool {
    guard let lastRun, lastRun.timeIntervalSince1970 > 0 else { return true }
    let interval = TimeInterval(settings.int(.KeyEscrowInterval)) * 3600
    guard now.timeIntervalSince(lastRun) < interval else { return true }
    cryptLog(.info, escrowLog,
             "The key was escrowed less than \(settings.int(.KeyEscrowInterval)) hour(s) ago, skipping")
    return false
  }

  // MARK: - Validation

  /// Validation runs fdesetup, so it happens at most once per KeyEscrowInterval.
  private func validationDue(now: Date = Date()) -> Bool {
    intervalPassed(since: settings.date(.LastValidation), now: now) && !backingOff()
  }

  private func intervalPassed(since last: Date?, now: Date = Date()) -> Bool {
    guard let last else { return true }
    let elapsed = now.timeIntervalSince(last)
    return elapsed < 0 || elapsed >= TimeInterval(settings.int(.KeyEscrowInterval)) * 3600
  }

  private func validateNow(_ key: String) throws -> Bool {
    _ = settings.set(.LastValidation, Date())
    return try validate(recoveryKey: key)
  }

  // MARK: - Refusals

  /// Waits after a first, second, third... refusal, in seconds. The last repeats.
  static let refusalDelays: [TimeInterval] = [1800, 3600, 7200, 14400, 21600]

  /// What an administrator changes to fix a refusal. Says whether there is an
  /// APIKey, never what it is.
  private var refusalSetup: String {
    let apiKey = settings.string(.APIKey).isEmpty ? "without" : "with"
    return "\(settings.string(.ServerURL)) \(settings.string(.APIKeyHeader)) \(apiKey) APIKey"
  }

  func backingOff(now: Date = Date()) -> Bool {
    guard settings.int(.RefusedCount) > 0, settings.string(.RefusedSetup) == refusalSetup else { return false }
    let remaining = settings.date(.RefusedUntil).timeIntervalSince(now)
    // A wait longer than any we set means the clock moved.
    guard remaining > 0, remaining <= Self.refusalDelays[Self.refusalDelays.count - 1] else { return false }
    cryptLog(.debug, escrowLog, "The server refused the last check-in, waiting before the next")
    return true
  }

  private func recordRefusal(now: Date = Date()) -> TimeInterval {
    let count = settings.string(.RefusedSetup) == refusalSetup ? max(settings.int(.RefusedCount), 0) : 0
    let delay = Self.refusalDelays[min(count, Self.refusalDelays.count - 1)]
    _ = settings.set(.RefusedCount, count + 1)
    _ = settings.set(.RefusedSetup, refusalSetup)
    _ = settings.set(.RefusedUntil, now.addingTimeInterval(delay))
    return delay
  }

  // MARK: - Sending

  func sendKey(_ data: CryptData) async throws -> CheckinResponse {
    cryptLog(.info, escrowLog, "Attempting to escrow the recovery key")
    let response = try await send(data)
    cryptLog(.info, escrowLog, "Key escrow successful")
    return response
  }

  static func post(_ data: CryptData) async throws -> CheckinResponse {
    try await ServerClient(configuration: try ServerConfiguration.fromPreferences()).escrow(data)
  }

  // MARK: - Rotation

  /// Acts on a rotation the server asked for: the held key is discarded so the
  /// plugin generates a new one at the next login.
  func handleServerRotation(_ response: CheckinResponse,
                            useKeychain: Bool,
                            outputPath: String) throws -> Bool {
    guard settings.bool(.RotateUsedKey), useKeychain || !settings.bool(.RemovePlist) else { return false }
    if !useKeychain, !FileManager.default.fileExists(atPath: outputPath) { return false }

    var rotated = false
    if response.rotationRequired {
      cryptLog(.info, escrowLog, "The server asked for a key rotation, removing the used key")
      try removeKey(useKeychain: useKeychain, outputPath: outputPath)
      rotated = true
      runPostRunCommand(useKeychain: useKeychain, outputPath: outputPath)
    }
    return rotated
  }

  /// Validates the key we hold and discards it when it no longer unlocks the
  /// disk, so the plugin can generate a replacement at the next login.
  func rotateInvalidKey(outputPath: String, useKeychain: Bool) throws {
    // A machine sitting at the login window has no console user; validating
    // there produced spurious failures (grahamgilbert/crypt#68).
    guard consoleUser() != nil else { return }

    // A keychain key is only judged once the server has it, so removing it
    // never loses the only copy.
    if useKeychain {
      guard case .key = keys.lookup(), settings.date(.LastEscrow).timeIntervalSince1970 > 0 else { return }
    }
    if !useKeychain, !FileManager.default.fileExists(atPath: outputPath) { return }

    // Only when a check-in is due.
    let lastSent = useKeychain ? settings.date(.LastEscrow) : (try? CryptData.read(from: outputPath))?.lastRun
    guard intervalPassed(since: lastSent), validationDue() else { return }

    guard let key = try recoveryKey(useKeychain: useKeychain, outputPath: outputPath) else { return }
    cryptLog(.info, escrowLog, "Checking that the current key is valid")
    // A check that cannot be made, or that means nothing while FileVault is not
    // fully on, must not cost the key or stop the check-in.
    do {
      if try validateNow(key) { return }
    } catch {
      cryptLog(.warning, escrowLog, "\(error)")
      return
    }
    guard fileVaultIsOn() else { return }
    try Task.checkCancellation()

    cryptLog(.warning, escrowLog, "The recovery key we hold is not valid, removing it")
    try removeKey(useKeychain: useKeychain, outputPath: outputPath)
    runPostRunCommand(useKeychain: useKeychain, outputPath: outputPath)
    throw CryptError(.keyInvalid, "removed an invalid recovery key")
  }

  /// Asks fdesetup whether a key still unlocks the disk.
  public func validate(recoveryKey: String) throws -> Bool {
    let request = ["Password": recoveryKey]
    let plist = try PropertyListSerialization.data(fromPropertyList: request, format: .xml, options: 0)
    let result = try runner.run("/usr/bin/fdesetup",
                                ["validaterecovery", "-inputplist"],
                                stdin: plist)
    let answer = result.trimmedOutput
    if answer == "true" { return true }
    if answer == "false" { return false }
    throw CryptError(.keyInvalid, "could not validate the recovery key: \(result.error)")
  }

  public func recoveryKey(useKeychain: Bool, outputPath: String) throws -> String? {
    if useKeychain {
      guard case let .key(key) = keys.lookup() else {
        throw CryptError(.noRecoveryKey, "the recovery key is not in the keychain")
      }
      return key
    }
    return try CryptData.read(from: outputPath).recoveryKey
  }

  public func removeKey(useKeychain: Bool, outputPath: String) throws {
    if useKeychain {
      // Recorded first, so a file left behind is never believed without proof.
      guard noteKeychainHeld()
      else { throw CryptError(.generalError, "could not record that the keychain held a key, not removing it") }
      if case let .key(key) = keys.lookup() { retireKeyFile(outputPath, removing: key) }
      guard keys.remove()
      else { throw CryptError(.generalError, "failed to remove the recovery key from the keychain") }
      return
    }
    try FileManager.default.removeItem(atPath: outputPath)
  }

  // MARK: - Post-run command

  /// Starts the administrator's command once the key has gone, so a machine that
  /// needs a new key can be told to log the user out or show a notification. It
  /// is not waited for, and its failure changes nothing.
  func runPostRunCommand(useKeychain: Bool, outputPath: String) {
    guard useKeychain || !FileManager.default.fileExists(atPath: outputPath) else { return }
    guard let command = postRunCommand(outputPath: outputPath) else { return }

    cryptLog(.info, escrowLog, "Starting the post-run command \(command.path)")
    if !launch(command.path, command.arguments) {
      cryptLog(.error, escrowLog, "Could not start the post-run command \(command.path)")
    }
  }

  /// A string is the path of one program, which is given the output path, as
  /// before. An array of two or more is a program and its own arguments. Nothing
  /// is split on spaces or handed to a shell.
  func postRunCommand(outputPath: String) -> (path: String, arguments: [String])? {
    let parts: [String]
    switch settings.get(.PostRunCommand) {
    case let text as String: parts = [text]
    case let list as [String]: parts = list
    default: return nil
    }
    guard let path = parts.first, !path.isEmpty else { return nil }
    var isDirectory = ObjCBool(false)
    guard path.hasPrefix("/"), FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory),
          !isDirectory.boolValue, FileManager.default.isExecutableFile(atPath: path)
    else {
      cryptLog(.error, escrowLog,
               "Skipping PostRunCommand, \(path) is not a program. Give arguments as an array")
      return nil
    }
    return (path, parts.count == 1 ? [outputPath] : Array(parts.dropFirst()))
  }
}
