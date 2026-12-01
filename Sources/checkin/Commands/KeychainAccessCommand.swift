import ArgumentParser
import CryptCore
import Darwin
import Foundation

struct KeychainAccessCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "keychain-access",
    abstract: "Report read access to the Crypt recovery-key item in the System Keychain."
  )

  func run() throws {
    try requireRoot()

    // Run only as a dedicated CLI process. Bound the Security call so a
    // wedged Keychain daemon cannot hold up a package installation.
    signal(SIGALRM, SIG_DFL)
    alarm(10)
    let status = probeSystemRecoveryKeyAccess()
    alarm(0)

    print(status.rawValue)
    if status == .unavailable { throw ExitCode.failure }
  }
}
