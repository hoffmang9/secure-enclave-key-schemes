// Shared SwiftUI view for the probe apps. The optional `autoRun` hook lets an
// app start its own background run on first appearance; when it is nil the
// view simply waits for the Run probe button.

import Foundation
import SwiftUI

#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

struct ContentView: View {
    @State private var output = "Tap Run"
    @State private var running = false

    // The hook runs on the main actor so the view state can be updated safely.
    var autoRun: (@MainActor (_ update: @escaping @MainActor (String) -> Void, _ finish: @escaping @MainActor () -> Void) -> Void)? = nil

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
        .onAppear {
            guard let autoRun, !running else { return }
            running = true
            autoRun({ output = $0 }, { running = false })
        }
    }
}
