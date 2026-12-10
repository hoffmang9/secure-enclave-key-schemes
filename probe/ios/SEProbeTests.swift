// This unit-test bundle must be hosted by an app target named SEProbe that
// contains probe/probe.swift, row.swift, seckey.swift and cryptokit.swift.
// The probe sources are not compiled into the test target itself, so keep
// them only in the app.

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
