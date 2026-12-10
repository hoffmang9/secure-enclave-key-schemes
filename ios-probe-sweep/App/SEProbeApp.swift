// This app uses the shared probe/probe.swift, which is a library file with no
// entry point. The command-line entry point lives in probe/main.swift.

import Foundation
import SwiftUI

#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

@main
struct SEProbeApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct ContentView: View {
    @State private var output = "Tap Run"
    @State private var running = false

    var body: some View {
        VStack(spacing: 12) {
            HStack(spacing: 12) {
                Button("Run probe") {
                    running = true
                    DispatchQueue.global(qos: .userInitiated).async {
                        let text = runSecureEnclaveProbe()
                        DispatchQueue.main.async {
                            output = text
                            running = false
                        }
                    }
                }
                .disabled(running)

                #if canImport(UIKit)
                Button("Copy") { UIPasteboard.general.string = output }
                #elseif canImport(AppKit)
                Button("Copy") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(output, forType: .string) }
                #endif

                ShareLink(item: output)
            }

            ScrollView([.vertical, .horizontal]) {
                Text(output)
                    .font(.system(.caption2, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding()
        .onAppear { UIApplication.shared.isIdleTimerDisabled = true; autoRun() }
    }

    // Auto-run on launch and write reports to Documents so they can be
    // pulled off the device with devicectl without any taps.
    private func autoRun() {
        guard !running else { return }
        running = true
        DispatchQueue.global(qos: .userInitiated).async {
            let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            let md = runSecureEnclaveProbe()
            let tsv = runSecureEnclaveProbe(tsv: true, includeUnsupported: false)
            let tsvAll = runSecureEnclaveProbe(tsv: true, includeUnsupported: true)
            try? md.write(to: docs.appendingPathComponent("report.md"), atomically: true, encoding: .utf8)
            try? tsv.write(to: docs.appendingPathComponent("report.tsv"), atomically: true, encoding: .utf8)
            try? tsvAll.write(to: docs.appendingPathComponent("report-all.tsv"), atomically: true, encoding: .utf8)
            try? "done".write(to: docs.appendingPathComponent("done.txt"), atomically: true, encoding: .utf8)
            DispatchQueue.main.async { output = md + "\n\n[sweep running...]" }
            let out = SweepOutput(dir: docs.appendingPathComponent("sweep"))
            let t0 = Date()
            let constants = runConstants(out)
            runKeyTypeAndSizeSweep(out, constants)
            runObjCScan(out)
            runCrossChecks(out)
            runSymbolCheck(out)
            try? "done in \(Int(Date().timeIntervalSince(t0)))s".write(to: docs.appendingPathComponent("sweep-done.txt"), atomically: true, encoding: .utf8)
            DispatchQueue.main.async {
                output = md + "\n\n[sweep done]"
                running = false
                UIApplication.shared.isIdleTimerDisabled = false
            }
        }
    }
}
