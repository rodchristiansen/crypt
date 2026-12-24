/*
 Crypt
 
 Copyright 2025 The Crypt Project.
 
 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at
 
 http://www.apache.org/licenses/LICENSE-2.0
 
 Unless required by applicable law or agreed to in writing, software
 distributed under the License is distributed on an "AS IS" BASIS,
 WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 See the License for the specific language governing permissions and
 limitations under the License.
 */

import Foundation
import Security
import CoreFoundation
import os.log

// fdesetup Errors
public enum FileVaultError: Error {
  case fdeSetupFailed(retCode: Int32)
  case outputPlistNull
  case outputPlistMalformed
}

// check authrestart capability
public func checkAuthRestart() -> Bool {
  let outPipe = Pipe.init()
  let authRestartCheck = Process.init()
  authRestartCheck.launchPath = "/usr/bin/fdesetup"
  authRestartCheck.arguments = ["supportsauthrestart"]
  authRestartCheck.standardOutput = outPipe
  authRestartCheck.launch()
  let outputData = outPipe.fileHandleForReading.availableData
  let outputString = String(data: outputData, encoding: String.Encoding.utf8) ?? ""
  if outputString.range(of: "true") != nil {
    cryptLog("Authrestart capability is 'true', will authrestart as appropriate", log: filevaultLog, type: .default)
    return true
  } else {
    cryptLog("Authrestart capability is 'false', reverting to standard reboot", log: filevaultLog, type: .default)
    return false
  }
}

// Check if some information on filevault whether it's encrypted and if decrypting.
public func getFVEnabled() -> (encrypted: Bool, decrypting: Bool) {
  fileVaultStatus() ?? (false, false)
}

/// The FileVault state, or nil when fdesetup did not answer in time.
func fileVaultStatus(timeout: TimeInterval = 10) -> (encrypted: Bool, decrypting: Bool)? {
  cryptLog("Checking the current status of FileVault..", log: filevaultLog, type: .default)
  let answer = ResultBox()
  let finished = runBounded("/usr/bin/fdesetup", ["status"], timeout: timeout) { status, output, _ in
    if status != -1 { answer.output = String(data: output, encoding: .utf8) }
  }
  guard finished, let output = answer.output else {
    cryptLog("fdesetup did not report the FileVault status", log: filevaultLog, type: .error)
    return nil
  }
  if (output.range(of: "FileVault is On.")) != nil {
    cryptLog("Filevault is On...", log: filevaultLog, type: .default)
    return (true, false)
  } else if output.range(of: "Decryption in progress:") != nil {
    cryptLog("FileVault Decryption in progress...", log: filevaultLog, type: .error)
    return (true, true)
  } else {
    cryptLog("FileVault is not enabled...", log: filevaultLog, type: .error)
    return (false, false)
  }
}

/// Written by the command's thread before it signals, read only after the wait.
private final class ResultBox: @unchecked Sendable {
  var output: String?
}

/// Runs a command, waiting no longer than `timeout`. A command still running is
/// left to finish, never killed, and `completion` runs when it does. Returns
/// false when the wait timed out. A command that cannot start reports status -1.
/// With `capture` the output goes straight to that new root-only file, so it
/// lands even if this process has gone; the caller removes the file.
@discardableResult
func runBounded(_ path: String, _ arguments: [String], stdin: Data? = nil, timeout: TimeInterval,
                capture: String? = nil,
                completion: @escaping @Sendable (Int32, Data, Data) -> Void) -> Bool {
  let process = Process()
  process.executableURL = URL(fileURLWithPath: path)
  process.arguments = arguments
  let inPipe = Pipe()
  let outPipe = Pipe()
  let errorPipe = Pipe()
  process.standardInput = inPipe
  process.standardOutput = outPipe
  process.standardError = errorPipe
  if let capture {
    // Without a place for the output the command must not run at all.
    guard let output = newPrivateFile(capture), let errors = newPrivateFile(capture + ".err") else {
      completion(-1, Data(), Data("could not create \(capture)".utf8))
      return true
    }
    process.standardOutput = output
    process.standardError = errors
  }
  do {
    try process.run()
  } catch {
    completion(-1, Data(), Data(error.localizedDescription.utf8))
    return true
  }

  // A child that exits without reading must not raise SIGPIPE in the login process.
  _ = fcntl(inPipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
  if let stdin { try? inPipe.fileHandleForWriting.write(contentsOf: stdin) }
  try? inPipe.fileHandleForWriting.close()

  let done = DispatchSemaphore(value: 0)
  DispatchQueue.global(qos: .userInitiated).async {
    var output = Data()
    var error = Data()
    if let capture {
      process.waitUntilExit()
      output = FileManager.default.contents(atPath: capture) ?? Data()
      error = FileManager.default.contents(atPath: capture + ".err") ?? Data()
      unlink(capture + ".err")
    } else {
      output = (try? outPipe.fileHandleForReading.readToEnd()) ?? Data()
      error = (try? errorPipe.fileHandleForReading.readToEnd()) ?? Data()
      process.waitUntilExit()
    }
    completion(process.terminationStatus, output, error)
    done.signal()
  }
  return done.wait(timeout: .now() + timeout) == .success
}

private func newPrivateFile(_ path: String) -> FileHandle? {
  let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
  return fd < 0 ? nil : FileHandle(fileDescriptor: fd, closeOnDealloc: true)
}

/// Whether fdesetup says the key unlocks the disk. Anything but a plain yes,
/// including no answer in time, is false.
func fileVaultAccepts(_ key: String, timeout: TimeInterval = 10) -> Bool {
  guard let request = try? PropertyListSerialization.data(fromPropertyList: ["Password": key], format: .xml, options: 0)
  else { return false }
  let answer = ResultBox()
  let finished = runBounded("/usr/bin/fdesetup", ["validaterecovery", "-inputplist"],
                            stdin: request, timeout: timeout) { status, output, _ in
    if status != -1 { answer.output = String(data: output, encoding: .utf8) }
  }
  return finished && answer.output?.trimmingCharacters(in: .whitespacesAndNewlines) == "true"
}

// MARK: - The login plugin's decision

enum KeyPresence: Equatable {
  case held, missing, unknown
}

/// Whether the machine holds a key. In keychain mode a key still waiting in the
/// output file counts, and a keychain that cannot be searched is not "missing".
/// A file that may hold a dead key counts only when FileVault accepts it, as in
/// checkin, so that otherwise a replacement gets made.
func keyPresence(useKeychain: Bool, outputPath: String, owner: uid_t = 0,
                 keychainDate: Date? = getPref(key: .KeychainKeyDate) as? Date,
                 accepts: (String) -> Bool = { fileVaultAccepts($0) },
                 keychain: () -> KeyPresence = keychainKeyPresence) -> KeyPresence {
  if !useKeychain { return checkFileExists(path: outputPath) ? .held : .missing }
  let found = keychain()
  guard found == .missing, let file = readKeyFile(atPath: outputPath, owner: owner) else { return found }
  return file.isCurrent(keychainDate: keychainDate) || accepts(file.key) ? .held : .missing
}

/// Looks for the item without asking for its data, so no access list is
/// consulted and nothing can prompt at the login window.
func keychainKeyPresence() -> KeyPresence {
  guard let keychain = getSecKeychain(path: systemKeychainPath) else { return .unknown }
  let query: [CFString: Any] = [
    kSecClass: kSecClassGenericPassword,
    kSecMatchSearchList: [keychain],
    kSecAttrLabel: recoveryKeyLabel,
    kSecReturnAttributes: true,
  ]
  var result: CFTypeRef?
  switch KeychainLookup(status: SecItemCopyMatching(query as CFDictionary, &result)) {
  case .found: return .held
  case .notFound: return .missing
  case .failed: return .unknown
  }
}

/// Whether this login should generate a new recovery key. RemovePlist and
/// RotatedKey limit the missing-key case only in file mode: RotatedKey records
/// that a GenerateNewKey request was met.
func shouldGenerateKey(presence: KeyPresence, username: String, useKeychain: Bool, removePlist: Bool,
                       rotateUsedKey: Bool, generateNewKey: Bool, rotatedKey: Bool) -> Bool {
  if generateNewKey && !rotatedKey { return true }
  guard rotateUsedKey, presence == .missing, !["root", "_mbsetupuser"].contains(username) else { return false }
  return useKeychain || (!removePlist && !rotatedKey)
}

func enableFileVault(_ theSettings: NSDictionary, filepath: String) throws -> Bool {
  cryptLog("Attempting to enable FileVault", log: filevaultLog, type: .default)
  let inputPlist = try PropertyListSerialization.data(fromPropertyList: theSettings,
                                                      format: PropertyListSerialization.PropertyListFormat.xml, options: 0)

  let inPipe = Pipe.init()
  let outPipe = Pipe.init()
  let errorPipe = Pipe.init()

  let task = Process.init()
  task.launchPath = "/usr/bin/fdesetup"
  task.arguments = ["enable", "-outputplist", "-inputplist"]

//  // check if we should do an authrestart on enablement
//  if checkAuthRestart() {
//    cryptLog("adding -authrestart flag at index 1 of our task arguments...", log: filevaultLog, type: .default)
//    task.arguments?.insert("-authrestart", at: 1)
//  }

  // if there's an IRK, need to add the -keychain argument to keep us from failing.
  let instKeyPath = "/Library/Keychains/FileVaultMaster.keychain"
  if checkFileExists(path: instKeyPath) {
    cryptLog("Appending -keychain to the end of our task arguments...", log: filevaultLog, type: .default)
    task.arguments?.append("-keychain")
  }

  cryptLog("Running /usr/bin/fdesetup %{public}@", log: filevaultLog, type: .default, String(describing: task.arguments))

  task.standardInput = inPipe
  task.standardOutput = outPipe
  task.standardError = errorPipe
  task.launch()
  inPipe.fileHandleForWriting.write(inputPlist)
  inPipe.fileHandleForWriting.closeFile()
  task.waitUntilExit()

  cryptLog("Trying to get output data", log: filevaultLog, type: .default)
  let outputData = outPipe.fileHandleForReading.readDataToEndOfFile()
  outPipe.fileHandleForReading.closeFile()

  let errorData = errorPipe.fileHandleForReading.readDataToEndOfFile()
  let errorMessage = String(data: errorData, encoding: .utf8)
  errorPipe.fileHandleForReading.closeFile()

  if task.terminationStatus != 0 {
    let termstatus = String(describing: task.terminationStatus)
    cryptLog("fdesetup terminated with a NON-Zero exit status: %{public}@", log: filevaultLog, type: .error, termstatus)
    cryptLog("fdesetup Standard Error: %{public}@", log: filevaultLog, type: .error, String(describing: errorMessage))
    throw FileVaultError.fdeSetupFailed(retCode: task.terminationStatus)
  }

  if outputData.count == 0 {
    cryptLog("Found nothing in output data", log: filevaultLog, type: .error)
    throw FileVaultError.outputPlistNull
  }

  // try to write the output to disk or the in the keychain depending on preferences set on the machine.
  return try handleFileVaultOutput(outputData: outputData, filepath: filepath)
}

/// Generates a new recovery key and keeps it. Login waits at most `timeout`;
/// a slower fdesetup is left running and its key is kept when it arrives.
/// `onKept` runs once a new key has been saved.
func rotateRecoveryKey(_ theSettings: NSDictionary, filepath: String, timeout: TimeInterval = 30,
                       onKept: @escaping @Sendable () -> Void) throws {
  cryptLog("Attempting to Rotate Recovery Key...", log: filevaultLog, type: .default)

  let inputPlist = try PropertyListSerialization.data(fromPropertyList: theSettings,
                                                      format: .xml, options: 0)

  let pending = "\(filepath).pending-\(UUID().uuidString)"
  let finished = runBounded("/usr/bin/fdesetup", ["changerecovery", "-personal", "-outputplist", "-inputplist"],
                            stdin: inputPlist, timeout: timeout, capture: pending) { status, outputData, errorData in
    if status != 0 {
      if outputData.isEmpty { unlink(pending) }
      cryptLog("Error: fdesetup terminated with a NON-Zero exit status: %{public}@", log: filevaultLog, type: .error, String(describing: status))
      cryptLog("fdesetup Standard Error: %{public}@", log: filevaultLog, type: .error, String(data: errorData, encoding: .utf8) ?? "")
      return
    }
    if outputData.isEmpty {
      unlink(pending)
      cryptLog("Error: Found nothing in output data", log: filevaultLog, type: .error)
      return
    }
    // When neither place takes the key the pending file stays, to be claimed later.
    if (try? handleFileVaultOutput(outputData: outputData, filepath: filepath)) == true {
      unlink(pending)
      onKept()
    }
  }
  if !finished {
    cryptLog("fdesetup is still running, letting the login continue", log: filevaultLog, type: .error)
  }
}

public func checkFileExists(path: String) -> Bool {
  cryptLog("Checking to see if %{public}@ exists...", log: filevaultLog, type: .default, String(describing: path))
  let fm = FileManager.default
  if fm.fileExists(atPath: path) {
    cryptLog("%{public}@ exists...", log: filevaultLog, type: .default, String(describing: path))
    return true
  } else {
    cryptLog("%{public}@ does NOT exist...", log: filevaultLog, type: .default, String(describing: path))
    return false
  }
}

/// A key in a file, and when the plugin put it there because the keychain
/// would not take it.
struct KeyFile {
  let key: String
  let refusedAt: TimeInterval?

  /// Whether the file may be believed without proof. It may when the keychain
  /// never held a key, which is an upgrade, or when the plugin wrote it after
  /// the last key the keychain took. Any other file may hold a dead key.
  func isCurrent(keychainDate: Date?) -> Bool {
    guard let keychainDate else { return true }
    return refusedAt.map { $0 >= keychainDate.timeIntervalSince1970 } ?? false
  }
}

private let refusedAtField = "KeychainRefusedAt"

/// Reads a key file only root could have written: a regular file with no other
/// links, owned by root and not writable by group or others. The checks and the
/// read use one descriptor, so the file cannot be swapped between them.
func readKeyFile(atPath path: String, owner: uid_t = 0) -> KeyFile? {
  let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
  if fd < 0 { return nil }
  let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
  var info = stat()
  guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_nlink == 1,
        info.st_uid == owner, info.st_mode & (S_IWGRP | S_IWOTH) == 0, info.st_size < 1_048_576
  else {
    cryptLog("Ignoring %{public}@: not a plain file that only root can write", log: filevaultLog, type: .error, path)
    return nil
  }
  guard let data = try? handle.readToEnd(),
        let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
        let values = plist as? [String: Any],
        let key = values["RecoveryKey"] as? String, !key.isEmpty
  else { return nil }
  return KeyFile(key: key, refusedAt: (values[refusedAtField] as? NSNumber)?.doubleValue)
}

/// Renames a key file out of the way. It is never deleted.
@discardableResult
func setAsideKeyFile(_ path: String) -> Bool {
  let aside = "\(path).invalid-\(Int(Date().timeIntervalSince1970))-\(UUID().uuidString.prefix(4))"
  guard rename(path, aside) == 0 else {
    cryptLog("Could not rename %{public}@", log: filevaultLog, type: .error, path)
    return false
  }
  cryptLog("Kept %{public}@ as %{public}@", log: filevaultLog, type: .default, path, aside)
  return true
}

private func writeKeyPlist(_ values: [String: Any], to path: String) throws {
  let data = try PropertyListSerialization.data(fromPropertyList: values, format: .xml, options: 0)
  try data.write(to: URL(fileURLWithPath: path), options: .atomic)
  try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
}

/// Takes over fdesetup output that no process stayed to store: it becomes the
/// output file, marked with the time fdesetup wrote it. A file still being
/// written does not parse and is left for later.
func claimPendingKeys(outputPath: String, owner: uid_t = 0) {
  let url = URL(fileURLWithPath: outputPath)
  let directory = url.deletingLastPathComponent()
  let prefix = url.lastPathComponent + ".pending-"
  let names = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
  let pending = names.filter { $0.hasPrefix(prefix) && !$0.hasSuffix(".err") }.compactMap { name -> (String, Date)? in
    let path = directory.appendingPathComponent(name).path
    let written = try? FileManager.default.attributesOfItem(atPath: path)[.modificationDate] as? Date
    return written.map { (path, $0) }
  }
  for (path, written) in pending.sorted(by: { $0.1 < $1.1 }) {
    guard readKeyFile(atPath: path, owner: owner) != nil,
          let data = FileManager.default.contents(atPath: path),
          var values = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any]
    else { continue }
    if FileManager.default.fileExists(atPath: outputPath), !setAsideKeyFile(outputPath) { return }
    values[refusedAtField] = written.timeIntervalSince1970
    do {
      try writeKeyPlist(values, to: outputPath)
      try FileManager.default.removeItem(atPath: path)
      cryptLog("Recovered a new key from %{public}@", log: filevaultLog, type: .default, path)
    } catch {
      cryptLog("Could not move %{public}@ into place: %{public}@", log: filevaultLog, type: .error, path, error.localizedDescription)
    }
  }
}

/// Processes the output from a FileVault operation and handles the storage of recovery information
///
/// This function takes the output data from a FileVault operation and either stores the recovery key
/// in the system keychain or writes the entire output plist to disk, depending on preferences.
///
/// - Parameters:
///   - outputData: The data returned from the FileVault operation
///   - filepath: The path where the plist should be written if not using keychain storage
///
/// - Returns: A boolean indicating whether the operation was successful
///
/// - Throws: Errors that may occur during plist serialization or file writing operations
private func handleFileVaultOutput(outputData: Data, filepath: String) throws -> Bool {

  var format: PropertyListSerialization.PropertyListFormat = .xml

  // Deserialize the output data to a property list
  guard let outputPlist = try? PropertyListSerialization.propertyList(
    from: outputData,
    options: .mutableContainersAndLeaves,
    format: &format
  ) else {
    cryptLog("Error: Failed to deserialize output data", log: filevaultLog, type: .error)
    return false
  }

  // Cast the outputPlist to a dictionary
  guard let dictionary = outputPlist as? [String: Any] else {
    cryptLog("Error: Failed to cast the FileVault enablement output to a dictionary", log: filevaultLog, type: .error)
    return false
  }

  // Access the "RecoveryKey" from the dictionary we can use this to write to the keychain
  guard let recoveryKey = dictionary["RecoveryKey"] as? String else {
    cryptLog("Error: Could not find 'RecoveryKey' in the output", log: filevaultLog, type: .error)
    return false
  }

  return keepRecoveryKey(dictionary, key: recoveryKey, useKeychain: prefBool(.StoreRecoveryKeyInKeychain),
                         filepath: filepath) { key in
    let acl = recoveryKeyACL()
    guard syncRecoveryKeyToKeychain(label: recoveryKeyLabel, recoveryKey: key, keychain: systemKeychainPath, apps: acl.readers, owners: acl.owners, makeInvisible: acl.invisible) else {
      return false
    }
    // We should clear the LastEscrow pref value so we queue up a sync at first run of checkin.
    _ = setPref(key: .LastEscrow, value: Date(timeIntervalSince1970: 0))
    _ = setPref(key: .KeychainKeyDate, value: Date())
    // A new key gets one attempt even while backing off from a refusal.
    _ = setPref(key: .RefusedCount, value: 0)
    return true
  }
}

/// Keeps the key fdesetup has just made. The old key is already dead, so when
/// the keychain will not take the new one it goes to the output file, where
/// checkin finds it, sends it and moves it into the keychain.
func keepRecoveryKey(_ output: [String: Any], key: String, useKeychain: Bool, filepath: String,
                     storeInKeychain: (String) -> Bool) -> Bool {
  var output = output
  if useKeychain {
    output[refusedAtField] = Date().timeIntervalSince1970
    if storeInKeychain(key) { return true }
    cryptLog("Error: Failed to sync recovery key to keychain, writing it to %{public}@ instead", log: filevaultLog, type: .error, filepath)
  }

  do {
    try writeKeyPlist(output, to: filepath)
    cryptLog("Successfully wrote output plist to %{public}@", log: filevaultLog, type: .default, filepath)
  } catch {
    cryptLog("Error writing output plist to disk: %{public}@", log: filevaultLog, type: .error, error.localizedDescription)
    return false
  }
  return true
}

private func getUsedKey() -> Bool {
  let task = Process()
  task.launchPath = "/usr/bin/fdesetup"
  task.arguments = ["usingrecoverykey"]
  let pipe = Pipe()
  task.standardOutput = pipe
  task.launch()
  let data = pipe.fileHandleForReading.readDataToEndOfFile()
  guard let output: String = String(data: data, encoding: String.Encoding.utf8)
  else { return false }
  return (output.range(of: "true") != nil)
}

func trim_string(_ the_string: String) -> String {
  let output = the_string.trimmingCharacters(
    in: CharacterSet.whitespacesAndNewlines)
  cryptLog("Trimming %{public}@ to %{public}@", log: checkLog, type: .default, String(describing: the_string), String(describing: output))
  return output
}

func getSkipUsers(username: String) -> Bool {
  cryptLog("Checking for any SkipUsers...", log: checkLog, type: .default)

  if username as String == "_mbsetupuser" {
    cryptLog("User is _mbsetupuser... Need to Skip...", log: checkLog, type: .error)
    return true
  }

  if username as String == "root" {
    cryptLog("User is root... Need to Skip...", log: checkLog, type: .error)
    return true
  }
  if let skipUsers = getPref(key: .SkipUsers) as? [String] {
    for user in skipUsers {
      if trim_string(user) == username as String {
        return true
      }
    }
  }
  return false
  }
