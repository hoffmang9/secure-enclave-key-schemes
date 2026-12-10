import Foundation
import Security

#if canImport(CryptoKit)
import CryptoKit
#endif

// SecKey constants below are from SecKey.h / SecItem.h in
// https://github.com/apple-oss-distributions/Security/tree/Security-61901.120.67
// CryptoKit type and method names follow
// https://developer.apple.com/documentation/cryptokit/secureenclave
// and its P256, MLKEM768/MLKEM1024, and MLDSA65/MLDSA87 child pages.

func takeError(_ error: Unmanaged<CFError>?) -> CFError? {
    return error?.takeRetainedValue()
}

func cleanedText(_ value: String) -> String {
    var cleaned = value.replacingOccurrences(of: "\r", with: " ")
    cleaned = cleaned.replacingOccurrences(of: "\n", with: " ")
    cleaned = cleaned.replacingOccurrences(of: "\t", with: " ")
    return cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
}

func truncated(_ value: String, limit: Int = 80) -> String {
    return String(cleanedText(value).prefix(limit))
}

func describe(_ error: CFError?) -> String {
    guard let error = error else {
        return ""
    }

    let domain = CFErrorGetDomain(error) as String
    let code = CFErrorGetCode(error)
    var message = ""

    if let copiedDescription = CFErrorCopyDescription(error) {
        message = copiedDescription as String
    }

    message = truncated(message)
    if message.isEmpty {
        return "\(domain):\(code)"
    }
    return "\(domain):\(code) \(message)"
}

func describe(_ error: Error) -> String {
    return cleanedText(String(describing: error))
}

func describe(_ error: CFError?, orElse fallback: String) -> String {
    let message = describe(error)
    return message.isEmpty ? fallback : message
}

func cfData(_ data: Data) -> CFData {
    return data as CFData
}

func sysctlString(_ name: String) -> String {
    var size = 0
    if sysctlbyname(name, nil, &size, nil, 0) != 0 {
        return "unknown"
    }
    if size <= 0 {
        return "unknown"
    }

    var buffer = [CChar](repeating: 0, count: size)
    let result = buffer.withUnsafeMutableBytes { rawBuffer -> Int32 in
        sysctlbyname(name, rawBuffer.baseAddress, &size, nil, 0)
    }
    if result != 0 {
        return "unknown"
    }

    return String(cString: buffer)
}

func makePrivateKeyUsageAccessControl() -> (acl: SecAccessControl?, error: String) {
    var accessControlError: Unmanaged<CFError>?
    guard let acl = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        .privateKeyUsage,
        &accessControlError
    ) else {
        let message = describe(takeError(accessControlError))
        return (
            nil,
            message.isEmpty ? "SecAccessControlCreateWithFlags returned nil" : message
        )
    }
    return (acl, "")
}

func runSecureEnclaveProbe(tsv: Bool = false, includeUnsupported: Bool = false) -> String {
    var rows: [Row] = []

    probeSecKeyRows(&rows)

    #if canImport(CryptoKit)
    cryptoKitProbeRows(&rows)
    #endif

    var lines = reportHeader()
    lines.append(contentsOf: tableLines(
        rows: rows,
        tsv: tsv,
        includeUnsupported: includeUnsupported
    ))
    lines.append(contentsOf: summaryLines(rows: rows))

    let hasMissingEntitlement = rows.contains { row in
        row.error.contains("-34018")
    }
    if hasMissingEntitlement {
        lines.append("# NOTE: -34018 = missing entitlement; run from a signed app target (see README)")
    }

    return lines.joined(separator: "\n")
}
