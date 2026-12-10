// SE completeness sweep. Ephemeral keys only: never sets kSecAttrIsPermanent,
// never writes the keychain, never prints key material.
import Foundation

let args = CommandLine.arguments
// Usage: SESweep [all|sweep|objc|xcheck] [output-dir]
// Default output directory: ./out, relative to the current working directory.
let mode = args.count > 1 ? args[1] : "all"
let out = SweepOutput(dir: URL(fileURLWithPath: args.count > 2 ? args[2] : "out", relativeTo: URL(fileURLWithPath: FileManager.default.currentDirectoryPath)).standardizedFileURL)
let constants = runConstants(out)
if mode == "all" || mode == "sweep" { runKeyTypeAndSizeSweep(out, constants) }
if mode == "all" || mode == "objc" { runObjCScan(out) }
if mode == "all" || mode == "xcheck" { runCrossChecks(out) }
