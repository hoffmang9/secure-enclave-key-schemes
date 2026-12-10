import Foundation
import Security

#if canImport(CryptoKit)
import CryptoKit
#endif

struct Row {
    var api = ""
    var type = ""
    var size = ""
    var accessControl = ""
    var created = ""
    var error = ""
    var algorithm = ""
    var operation = ""
    var key = ""
    var supported = ""
    var roundtrip = ""
}

func reportHeader() -> [String] {
    var lines: [String] = []
    lines.append("# Secure Enclave probe")
    lines.append("# Date: \(ISO8601DateFormatter().string(from: Date()))")

    #if os(macOS)
    lines.append("# Chip: \(sysctlString("machdep.cpu.brand_string"))")
    lines.append("# Machine: \(sysctlString("hw.machine"))")
    lines.append("# Model: \(sysctlString("hw.model"))")
    #elseif os(iOS)
    lines.append("# Machine: \(sysctlString("hw.machine"))")
    #else
    lines.append("# Machine: \(sysctlString("hw.machine"))")
    #endif

    lines.append("# OS: \(ProcessInfo.processInfo.operatingSystemVersionString)")

    #if compiler(>=6.2)
    lines.append("# Swift compiler: compiler>=6.2")
    #else
    lines.append("# Swift compiler: compiler<6.2")
    #endif

    #if canImport(CryptoKit)
    if #available(macOS 10.15, iOS 13.0, *) {
        let available = SecureEnclave.isAvailable
        lines.append("# CryptoKit SecureEnclave available: \(available ? "yes" : "no")")
    } else {
        lines.append("# CryptoKit SecureEnclave available: no (OS too old)")
    }
    #endif

    lines.append("# Each SecKey candidate is tried with and without a privateKeyUsage access control; the access_control column shows which variant worked.")
    return lines
}

func sanitizedCell(_ raw: String, markdown: Bool) -> String {
    var value = raw.replacingOccurrences(of: "\t", with: " ")
    value = value.replacingOccurrences(of: "\r", with: " ")
    value = value.replacingOccurrences(of: "\n", with: " ")
    if markdown {
        value = value.replacingOccurrences(of: "|", with: "/")
    }
    return value
}

func tableLines(rows: [Row], tsv: Bool, includeUnsupported: Bool) -> [String] {
    let columns = [
        "api",
        "type",
        "size",
        "access_control",
        "created",
        "error",
        "algorithm",
        "operation",
        "key",
        "supported",
        "roundtrip_ok"
    ]
    let matrixOperations: Set<String> = [
        "sign",
        "verify",
        "encrypt",
        "decrypt",
        "keyExchange"
    ]

    var lines: [String] = []
    if tsv {
        lines.append(columns.joined(separator: "\t"))
    } else {
        lines.append("| " + columns.joined(separator: " | ") + " |")
        let separators = Array(repeating: "---", count: columns.count)
        lines.append("|" + separators.joined(separator: "|") + "|")
    }

    for row in rows {
        let isMatrixRow = matrixOperations.contains(row.operation)
        if isMatrixRow && includeUnsupported == false && row.supported != "yes" {
            continue
        }

        let values = [
            row.api,
            row.type,
            row.size,
            row.accessControl,
            row.created,
            row.error,
            row.algorithm,
            row.operation,
            row.key,
            row.supported,
            row.roundtrip
        ]
        let cleaned = values.map { sanitizedCell($0, markdown: tsv == false) }

        if tsv {
            lines.append(cleaned.joined(separator: "\t"))
        } else {
            lines.append("| " + cleaned.joined(separator: " | ") + " |")
        }
    }

    return lines
}

func summaryLines(rows: [Row]) -> [String] {
    var lines = ["# Summary"]
    var seen: Set<String> = []

    for row in rows {
        let isCreated = row.created == "yes"
        let isKeyCreation = row.operation == "create" || row.operation == "generate"
        if isCreated && isKeyCreation {
            var description = "\(row.api) \(row.type)"
            if row.size.isEmpty == false {
                description += " \(row.size)-bit"
            }
            if seen.insert(description).inserted {
                lines.append("# - \(description)")
            }
        }
    }

    if lines.count == 1 {
        lines.append("# No Secure Enclave keys were created.")
    }

    return lines
}
