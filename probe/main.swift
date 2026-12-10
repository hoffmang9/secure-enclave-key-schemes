import Foundation

let arguments = CommandLine.arguments
let tsvRequested = arguments.contains("--tsv")
let allRequested = arguments.contains("--all")
print(runSecureEnclaveProbe(tsv: tsvRequested, includeUnsupported: allRequested))
exit(0)
