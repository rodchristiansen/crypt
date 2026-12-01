import ArgumentParser
import CryptCore
import Darwin
import Foundation
import Security

public enum ManualCheckinMode: Sendable {
  case verify
  case escrow
  case checkAuthMechs
  case rotate
}

extension CheckinCLI {
  private static let manualRunSlot = DispatchSemaphore(value: 1)

  private static func reserveManualRun() -> Bool {
    manualRunSlot.wait(timeout: .now()) == .success
  }

  public static func runManual(
    _ mode: ManualCheckinMode, output: @escaping @Sendable (String) -> Void
  ) async -> Int32 {
    guard geteuid() == 0 else { return CryptExitCode.notRoot.rawValue }
    guard reserveManualRun() else {
      output("A run is already in progress.")
      return EX_TEMPFAIL
    }
    defer { manualRunSlot.signal() }

    var interactionAllowed = DarwinBoolean(false)
    guard SecKeychainGetUserInteractionAllowed(&interactionAllowed) == errSecSuccess,
          SecKeychainSetUserInteractionAllowed(false) == errSecSuccess else {
      output("Could not disable interactive Keychain prompts for this run.")
      return EXIT_FAILURE
    }
    defer { SecKeychainSetUserInteractionAllowed(interactionAllowed.boolValue) }

    return await ManagedLog.$output.withValue(output) {
      await PrivilegedPreferences.withManualRun {
        let previousLevel = ManagedLog.minimumLevel
        let previousEcho = ManagedLog.echoToStandardOutput
        ManagedLog.minimumLevel = .info
        ManagedLog.echoToStandardOutput = true
        defer {
          ManagedLog.minimumLevel = previousLevel
          ManagedLog.echoToStandardOutput = previousEcho
        }

        do {
          try Task.checkCancellation()
          switch mode {
          case .verify:
            try await Verify().run()
          case .escrow:
            var command = Escrow()
            command.force = true
            try await command.run()
          case .checkAuthMechs:
            try AuthMechsCommand.Check().run()
          case .rotate:
            try await Rotate().run()
          }
          return EXIT_SUCCESS
        } catch is CancellationError {
          return 128 + SIGTERM
        } catch let status as ExitCode {
          return status.rawValue
        } catch {
          return reportedFailure(error).rawValue
        }
      }
    }
  }
}
