import CryptCheckin
import Darwin
import Foundation
import XCTest
@testable import ManagedEncryptionEscrowHelper

final class ManualCheckinTests: XCTestCase {
    func testManualRunnerRejectsAnUnprivilegedCaller() async throws {
        guard geteuid() != 0 else { throw XCTSkip("Requires an unprivileged test process.") }
        let status = await CheckinCLI.runManual(.verify) { _ in
            XCTFail("An unprivileged caller must not start the engine.")
        }
        XCTAssertEqual(status, 2)
    }
}
