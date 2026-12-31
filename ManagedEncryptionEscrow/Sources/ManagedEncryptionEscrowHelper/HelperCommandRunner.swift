//
//  HelperCommandRunner.swift
//  ManagedEncryptionEscrowHelper
//
//  Implements the XPC protocol: runs the escrow engine in a fixed mode with output
//  streaming, and writes Crypt's system-level preferences once an
//  administrator has authorised the change.
//

import Foundation
import Security
import ManagedEncryptionEscrowXPC
import CryptCheckin

final class HelperCommandRunner: NSObject, HelperXPCProtocol, @unchecked Sendable {
    private let connection: NSXPCConnection
    private let runLock = NSLock()
    private var managedRun: Task<Void, Never>?

    private static var domain: CFString { EscrowConstants.preferenceDomain as CFString }

    init(connection: NSXPCConnection) {
        self.connection = connection
    }

    // MARK: - Authorization

    /// True when `externalForm` is an authorization reference that already
    /// holds the admin right. The helper never prompts: the GUI asked the
    /// administrator, and this only confirms the credential it was given.
    static func isAdminAuthorized(_ externalForm: Data) -> Bool {
        guard externalForm.count == MemoryLayout<AuthorizationExternalForm>.size else { return false }
        var form = AuthorizationExternalForm()
        withUnsafeMutableBytes(of: &form) { buffer in
            _ = externalForm.copyBytes(to: buffer)
        }
        var authRef: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&form, &authRef) == errAuthorizationSuccess, let authRef else {
            return false
        }
        defer { AuthorizationFree(authRef, []) }

        return EscrowConstants.adminRight.withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { itemPointer in
                var rights = AuthorizationRights(count: 1, items: itemPointer)
                let status = AuthorizationCopyRights(authRef, &rights, nil, [.extendRights], nil)
                return status == errAuthorizationSuccess
            }
        }
    }

    // MARK: - Runs

    func run(mode: String, authorization: Data) {
        let clientProxy = connection.remoteObjectProxy as? HelperXPCClientProtocol

        guard let runMode = RunMode(rawValue: mode) else {
            clientProxy?.didEncounterError("Unknown run mode: \(mode)")
            clientProxy?.runDidComplete(success: false, exitCode: -1)
            return
        }
        if runMode.requiresAdmin && !Self.isAdminAuthorized(authorization) {
            clientProxy?.didEncounterError("\(runMode.title) needs an administrator.")
            clientProxy?.runDidComplete(success: false, exitCode: -1)
            return
        }
        runLock.withLock {
            guard managedRun == nil else {
                clientProxy?.didEncounterError("A run is already in progress.")
                return
            }
            runBundled(runMode)
        }
    }

    private func runBundled(_ mode: RunMode) {
        let engineMode: ManualCheckinMode
        switch mode {
        case .verify: engineMode = .verify
        case .escrow: engineMode = .escrow
        case .checkAuthMechs: engineMode = .checkAuthMechs
        case .rotate: engineMode = .rotate
        }

        managedRun = Task { [weak self] in
            let status = await CheckinCLI.runManual(engineMode) { [weak self] text in
                let proxy = self?.connection.remoteObjectProxy as? HelperXPCClientProtocol
                for line in TerminalOutput.lines(text) {
                    proxy?.didReceiveOutput(RecoveryKeyRedactor.redact(line))
                }
            }
            guard let self else { return }
            runLock.withLock {
                managedRun = nil
                let proxy = connection.remoteObjectProxy as? HelperXPCClientProtocol
                proxy?.runDidComplete(success: status == EXIT_SUCCESS, exitCode: status)
            }
        }
    }

    func stop() {
        cancelActiveRun()
    }

    func cancelActiveRun() {
        runLock.withLock {
            managedRun?.cancel()
        }
    }

    // MARK: - Preferences
    //
    // Writes land in /Library/Preferences/com.grahamgilbert.crypt.plist
    // (any user, any host), which checkin and the login plugin read as root.
    // The domain is fixed, only the keys the window edits are accepted, and
    // every write needs an administrator: the server URL decides where the
    // recovery key is sent.

    func setBoolPreference(key: String, value: Bool, authorization: Data, withReply reply: @escaping (Bool) -> Void) {
        write(key: key, value: value as CFBoolean, authorization: authorization, reply: reply)
    }

    func setIntPreference(key: String, value: Int, authorization: Data, withReply reply: @escaping (Bool) -> Void) {
        write(key: key, value: value as CFNumber, authorization: authorization, reply: reply)
    }

    func setStringPreference(key: String, value: String, authorization: Data, withReply reply: @escaping (Bool) -> Void) {
        write(key: key, value: value as CFString, authorization: authorization, reply: reply)
    }

    func setArrayPreference(key: String, value: [String], authorization: Data, withReply reply: @escaping (Bool) -> Void) {
        write(key: key, value: value as CFArray, authorization: authorization, reply: reply)
    }

    func removePreference(key: String, authorization: Data, withReply reply: @escaping (Bool) -> Void) {
        write(key: key, value: nil, authorization: authorization, reply: reply)
    }

    private func write(key: String, value: CFPropertyList?, authorization: Data, reply: @escaping (Bool) -> Void) {
        guard CryptPreferenceKey.isWritable(key), Self.isAdminAuthorized(authorization) else {
            reply(false)
            return
        }
        CFPreferencesSetValue(key as CFString, value, Self.domain, kCFPreferencesAnyUser, kCFPreferencesAnyHost)
        reply(CFPreferencesSynchronize(Self.domain, kCFPreferencesAnyUser, kCFPreferencesAnyHost))
    }

    // MARK: - Version

    func getHelperVersion(withReply reply: @escaping (String) -> Void) {
        reply(Self.bundleVersion)
    }

    /// The version of the app bundle the helper ships in.
    static let bundleVersion: String = {
        let ownPath = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        let infoPlist = ownPath
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Info.plist")
        guard let info = NSDictionary(contentsOf: infoPlist) else { return "unknown" }
        let short = info["CFBundleShortVersionString"] as? String ?? "unknown"
        let build = info["CFBundleVersion"] as? String ?? ""
        return build.isEmpty ? short : "\(short).\(build)"
    }()
}
