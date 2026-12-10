// SE completeness sweep. Ephemeral keys only: never sets kSecAttrIsPermanent,
// never writes the keychain, never prints key material.
import Foundation

enum Mode: String {
    case all, sweep, objc, xcheck
}

let args = CommandLine.arguments
// Usage: SESweep [all|sweep|objc|xcheck] [output-dir]
// Default output directory: ./out, relative to the current working directory.
guard let mode = Mode(rawValue: args.count > 1 ? args[1] : "all") else {
    FileHandle.standardError.write(Data("usage: SESweep [all|sweep|objc|xcheck] [output-dir]\n".utf8))
    exit(2)
}
let out = SweepOutput(dir: URL(fileURLWithPath: args.count > 2 ? args[2] : "out", relativeTo: URL(fileURLWithPath: FileManager.default.currentDirectoryPath)).standardizedFileURL)
let constants = runConstants(out)
if mode == .all || mode == .sweep { runKeyTypeAndSizeSweep(out, constants) }
if mode == .all || mode == .objc { runObjCScan(out) }
if mode == .all || mode == .xcheck { runCrossChecks(out) }
