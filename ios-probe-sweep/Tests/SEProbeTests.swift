// Add probe.swift to the test target membership, or to both the app and test
// targets when the tests are hosted by the app. The simplest setup is to add
// probe.swift to BOTH targets.

import XCTest

@testable import SEProbe

final class SEProbeTests: XCTestCase {
    func testRunProbe() {
        let output = runSecureEnclaveProbe(tsv: true, includeUnsupported: false)
        XCTAssertTrue(output.contains("Secure Enclave probe"))

        let attachment = XCTAttachment(string: output)
        attachment.lifetime = .keepAlways
        attachment.name = "se-probe-output.tsv"
        add(attachment)

        print(output)
    }
}
