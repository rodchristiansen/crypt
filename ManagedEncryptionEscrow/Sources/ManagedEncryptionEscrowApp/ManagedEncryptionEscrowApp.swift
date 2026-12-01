//
//  ManagedEncryptionEscrowApp.swift
//  Managed Encryption Escrow
//
//  SwiftUI window for Crypt: its preferences, a manual checkin run with live
//  output, and the log of every run.
//

import CryptCheckin
import ManagedEncryptionEscrowHelper
import SwiftUI

@main
struct ManagedEncryptionEscrowEntry {
    @MainActor
    static func main() async {
        let arguments = CommandLine.arguments.dropFirst().filter { !$0.hasPrefix("-psn_") }
        switch arguments.first {
        case "--cli":
            await CheckinCLI.run(arguments: Array(arguments.dropFirst()))
        case "--helper":
            guard geteuid() == 0 else {
                FileHandle.standardError.write(Data("Helper mode requires root.\n".utf8))
                exit(EXIT_FAILURE)
            }
            HelperDaemon.run()
        case nil:
            if geteuid() == 0 || CommandLine.arguments[0].hasSuffix("/checkin") {
                await CheckinCLI.run(arguments: [])
            } else {
                ManagedEncryptionEscrowApp.main()
            }
        default:
            await CheckinCLI.run(arguments: arguments)
        }
    }
}

struct ManagedEncryptionEscrowApp: App {
    @State private var xpcClient = XPCClient()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environment(xpcClient)
                .frame(minWidth: 700, minHeight: 500)
        }
        .windowResizability(.contentSize)
        .defaultSize(width: 850, height: 748)
    }
}
