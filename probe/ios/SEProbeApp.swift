// App entry point for a hand-made app target. Add this file to the app
// target together with probe/probe.swift, row.swift, seckey.swift,
// cryptokit.swift and probe/ios/ProbeView.swift (not main.swift). The app
// must be named SEProbe.

import SwiftUI

@main
struct SEProbeApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}
