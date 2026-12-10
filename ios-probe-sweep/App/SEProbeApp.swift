// iOS app entry for the completeness sweep. It shows the shared
// probe/ios/ProbeView.swift view and auto-runs the probe plus sweep on launch,
// writing reports to the app's Documents folder.

import Foundation
import SwiftUI
import UIKit

@main
struct SEProbeApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView(autoRun: autoRunSweep)
        }
    }
}

// The hook runs on the main actor so the view state can be updated safely.
@MainActor
func autoRunSweep(update: @escaping @MainActor (String) -> Void, finish: @escaping @MainActor () -> Void) {
    UIApplication.shared.isIdleTimerDisabled = true
    DispatchQueue.global(qos: .userInitiated).async {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let md = runSecureEnclaveProbe()
        let tsv = runSecureEnclaveProbe(tsv: true, includeUnsupported: false)
        let tsvAll = runSecureEnclaveProbe(tsv: true, includeUnsupported: true)
        try? md.write(to: docs.appendingPathComponent("report.md"), atomically: true, encoding: .utf8)
        try? tsv.write(to: docs.appendingPathComponent("report.tsv"), atomically: true, encoding: .utf8)
        try? tsvAll.write(to: docs.appendingPathComponent("report-all.tsv"), atomically: true, encoding: .utf8)
        try? "done".write(to: docs.appendingPathComponent("done.txt"), atomically: true, encoding: .utf8)
        DispatchQueue.main.async { update(md + "\n\n[sweep running...]") }
        let out = SweepOutput(dir: docs.appendingPathComponent("sweep"))
        let t0 = Date()
        let constants = runConstants(out)
        runKeyTypeAndSizeSweep(out, constants)
        runObjCScan(out)
        runCrossChecks(out)
        runSymbolCheck(out)
        try? "done in \(Int(Date().timeIntervalSince(t0)))s".write(to: docs.appendingPathComponent("sweep-done.txt"), atomically: true, encoding: .utf8)
        DispatchQueue.main.async {
            update(md + "\n\n[sweep done]")
            finish()
            UIApplication.shared.isIdleTimerDisabled = false
        }
    }
}
