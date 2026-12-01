import CryptCheckin
import Darwin
import Foundation
import XCTest
@testable import ManagedEncryptionEscrowHelper

final class ManualCheckinTests: XCTestCase {
    func testOnlyUsesBundledCheckinWhenTheInstalledScheduleSelectsIt() throws {
        let path = "/Applications/Utilities/Managed Encryption Escrow.app/Contents/MacOS/managedencryptionescrow"
        let cases = [
            ([path, "--cli"], true),
            (["/Library/Crypt/checkin"], false),
            ([path, "--helper"], false),
            ([path, "--cli", "rotate"], false),
        ]
        for (arguments, expected) in cases {
            let plist = try PropertyListSerialization.data(
                fromPropertyList: ["ProgramArguments": arguments], format: .xml, options: 0
            )
            XCTAssertEqual(HelperCommandRunner.usesBundledSchedule(plist), expected)
        }
        XCTAssertFalse(HelperCommandRunner.usesBundledSchedule(Data()))
    }

    func testManualRunnerRejectsAnUnprivilegedCaller() async throws {
        guard geteuid() != 0 else { throw XCTSkip("Requires an unprivileged test process.") }
        let status = await CheckinCLI.runManual(.verify) { _ in
            XCTFail("An unprivileged caller must not start the engine.")
        }
        XCTAssertEqual(status, 2)
    }
}
