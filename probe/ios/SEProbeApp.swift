// Add probe.swift to the same target as this app. It contains
// runSecureEnclaveProbe(); its top-level macOS command-line code is excluded
// on iOS by #if os(macOS).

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
    }
}
