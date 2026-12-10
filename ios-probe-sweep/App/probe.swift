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

struct Row {
    var api: String
    var type: String
    var size: String
    var accessControl: String
    var created: String
    var error: String
    var algorithm: String
    var operation: String
    var key: String
    var supported: String
    var roundtrip: String

    init(
        api: String = "",
        type: String = "",
        size: String = "",
        accessControl: String = "",
        created: String = "",
        error: String = "",
        algorithm: String = "",
        operation: String = "",
        key: String = "",
        supported: String = "",
        roundtrip: String = ""
    ) {
        self.api = api
        self.type = type
        self.size = size
        self.accessControl = accessControl
        self.created = created
        self.error = error
        self.algorithm = algorithm
        self.operation = operation
        self.key = key
        self.supported = supported
        self.roundtrip = roundtrip
    }
}

final class RowCollector {
    var rows: [Row] = []

    func add(
        api: String,
        type: String,
        size: String = "",
        accessControl: String = "",
        created: String = "",
        error: String = "",
        algorithm: String = "",
        operation: String = "",
        key: String = "",
        supported: String = "",
        roundtrip: String = ""
    ) {
        rows.append(
            Row(
                api: api,
                type: type,
                size: size,
                accessControl: accessControl,
                created: created,
                error: error,
                algorithm: algorithm,
                operation: operation,
                key: key,
                supported: supported,
                roundtrip: roundtrip
            )
        )
    }
}

struct KeyCandidate {
    let displayName: String
    let keyType: CFString
    let keySize: Int

    var isEC: Bool {
        return displayName == "ECSECPrimeRandom"
            || displayName == "EC"
            || displayName == "ECDSA(deprecated)"
    }
}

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

func allKeyCandidates() -> [KeyCandidate] {
    var candidates: [KeyCandidate] = [
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 192),
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 224),
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 256),
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 384),
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 521),
        KeyCandidate(displayName: "EC", keyType: kSecAttrKeyTypeEC, keySize: 256),
        KeyCandidate(displayName: "EC", keyType: kSecAttrKeyTypeEC, keySize: 384),
        KeyCandidate(displayName: "RSA", keyType: kSecAttrKeyTypeRSA, keySize: 1024),
        KeyCandidate(displayName: "RSA", keyType: kSecAttrKeyTypeRSA, keySize: 2048),
        KeyCandidate(displayName: "RSA", keyType: kSecAttrKeyTypeRSA, keySize: 3072),
        KeyCandidate(displayName: "RSA", keyType: kSecAttrKeyTypeRSA, keySize: 4096)
    ]

    #if os(macOS)
    candidates.append(KeyCandidate(displayName: "ECDSA(deprecated)", keyType: kSecAttrKeyTypeECDSA, keySize: 256))
    candidates.append(KeyCandidate(displayName: "ECDSA(deprecated)", keyType: kSecAttrKeyTypeECDSA, keySize: 384))
    candidates.append(KeyCandidate(displayName: "DSA", keyType: kSecAttrKeyTypeDSA, keySize: 1024))
    candidates.append(KeyCandidate(displayName: "DSA", keyType: kSecAttrKeyTypeDSA, keySize: 2048))
    #endif

    return candidates
}

func allSecKeyAlgorithms() -> [(String, SecKeyAlgorithm)] {
    var algorithms: [(String, SecKeyAlgorithm)] = [
        ("ecdhKeyExchangeCofactor", SecKeyAlgorithm.ecdhKeyExchangeCofactor),
        ("ecdhKeyExchangeCofactorX963SHA1", SecKeyAlgorithm.ecdhKeyExchangeCofactorX963SHA1),
        ("ecdhKeyExchangeCofactorX963SHA224", SecKeyAlgorithm.ecdhKeyExchangeCofactorX963SHA224),
        ("ecdhKeyExchangeCofactorX963SHA256", SecKeyAlgorithm.ecdhKeyExchangeCofactorX963SHA256),
        ("ecdhKeyExchangeCofactorX963SHA384", SecKeyAlgorithm.ecdhKeyExchangeCofactorX963SHA384),
        ("ecdhKeyExchangeCofactorX963SHA512", SecKeyAlgorithm.ecdhKeyExchangeCofactorX963SHA512),
        ("ecdhKeyExchangeStandard", SecKeyAlgorithm.ecdhKeyExchangeStandard),
        ("ecdhKeyExchangeStandardX963SHA1", SecKeyAlgorithm.ecdhKeyExchangeStandardX963SHA1),
        ("ecdhKeyExchangeStandardX963SHA224", SecKeyAlgorithm.ecdhKeyExchangeStandardX963SHA224),
        ("ecdhKeyExchangeStandardX963SHA256", SecKeyAlgorithm.ecdhKeyExchangeStandardX963SHA256),
        ("ecdhKeyExchangeStandardX963SHA384", SecKeyAlgorithm.ecdhKeyExchangeStandardX963SHA384),
        ("ecdhKeyExchangeStandardX963SHA512", SecKeyAlgorithm.ecdhKeyExchangeStandardX963SHA512),
        ("ecdsaSignatureDigestX962", SecKeyAlgorithm.ecdsaSignatureDigestX962),
        ("ecdsaSignatureDigestX962SHA1", SecKeyAlgorithm.ecdsaSignatureDigestX962SHA1),
        ("ecdsaSignatureDigestX962SHA224", SecKeyAlgorithm.ecdsaSignatureDigestX962SHA224),
        ("ecdsaSignatureDigestX962SHA256", SecKeyAlgorithm.ecdsaSignatureDigestX962SHA256),
        ("ecdsaSignatureDigestX962SHA384", SecKeyAlgorithm.ecdsaSignatureDigestX962SHA384),
        ("ecdsaSignatureDigestX962SHA512", SecKeyAlgorithm.ecdsaSignatureDigestX962SHA512),
        ("ecdsaSignatureMessageX962SHA1", SecKeyAlgorithm.ecdsaSignatureMessageX962SHA1),
        ("ecdsaSignatureMessageX962SHA224", SecKeyAlgorithm.ecdsaSignatureMessageX962SHA224),
        ("ecdsaSignatureMessageX962SHA256", SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256),
        ("ecdsaSignatureMessageX962SHA384", SecKeyAlgorithm.ecdsaSignatureMessageX962SHA384),
        ("ecdsaSignatureMessageX962SHA512", SecKeyAlgorithm.ecdsaSignatureMessageX962SHA512),
        ("ecdsaSignatureRFC4754", SecKeyAlgorithm.ecdsaSignatureRFC4754),
        ("eciesEncryptionCofactorVariableIVX963SHA224AESGCM", SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA224AESGCM),
        ("eciesEncryptionCofactorVariableIVX963SHA256AESGCM", SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM),
        ("eciesEncryptionCofactorVariableIVX963SHA384AESGCM", SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA384AESGCM),
        ("eciesEncryptionCofactorVariableIVX963SHA512AESGCM", SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA512AESGCM),
        ("eciesEncryptionCofactorX963SHA1AESGCM", SecKeyAlgorithm.eciesEncryptionCofactorX963SHA1AESGCM),
        ("eciesEncryptionCofactorX963SHA224AESGCM", SecKeyAlgorithm.eciesEncryptionCofactorX963SHA224AESGCM),
        ("eciesEncryptionCofactorX963SHA256AESGCM", SecKeyAlgorithm.eciesEncryptionCofactorX963SHA256AESGCM),
        ("eciesEncryptionCofactorX963SHA384AESGCM", SecKeyAlgorithm.eciesEncryptionCofactorX963SHA384AESGCM),
        ("eciesEncryptionCofactorX963SHA512AESGCM", SecKeyAlgorithm.eciesEncryptionCofactorX963SHA512AESGCM),
        ("eciesEncryptionStandardVariableIVX963SHA224AESGCM", SecKeyAlgorithm.eciesEncryptionStandardVariableIVX963SHA224AESGCM),
        ("eciesEncryptionStandardVariableIVX963SHA256AESGCM", SecKeyAlgorithm.eciesEncryptionStandardVariableIVX963SHA256AESGCM),
        ("eciesEncryptionStandardVariableIVX963SHA384AESGCM", SecKeyAlgorithm.eciesEncryptionStandardVariableIVX963SHA384AESGCM),
        ("eciesEncryptionStandardVariableIVX963SHA512AESGCM", SecKeyAlgorithm.eciesEncryptionStandardVariableIVX963SHA512AESGCM),
        ("eciesEncryptionStandardX963SHA1AESGCM", SecKeyAlgorithm.eciesEncryptionStandardX963SHA1AESGCM),
        ("eciesEncryptionStandardX963SHA224AESGCM", SecKeyAlgorithm.eciesEncryptionStandardX963SHA224AESGCM),
        ("eciesEncryptionStandardX963SHA256AESGCM", SecKeyAlgorithm.eciesEncryptionStandardX963SHA256AESGCM),
        ("eciesEncryptionStandardX963SHA384AESGCM", SecKeyAlgorithm.eciesEncryptionStandardX963SHA384AESGCM),
        ("eciesEncryptionStandardX963SHA512AESGCM", SecKeyAlgorithm.eciesEncryptionStandardX963SHA512AESGCM),
        ("rsaEncryptionOAEPSHA1", SecKeyAlgorithm.rsaEncryptionOAEPSHA1),
        ("rsaEncryptionOAEPSHA1AESGCM", SecKeyAlgorithm.rsaEncryptionOAEPSHA1AESGCM),
        ("rsaEncryptionOAEPSHA224", SecKeyAlgorithm.rsaEncryptionOAEPSHA224),
        ("rsaEncryptionOAEPSHA224AESGCM", SecKeyAlgorithm.rsaEncryptionOAEPSHA224AESGCM),
        ("rsaEncryptionOAEPSHA256", SecKeyAlgorithm.rsaEncryptionOAEPSHA256),
        ("rsaEncryptionOAEPSHA256AESGCM", SecKeyAlgorithm.rsaEncryptionOAEPSHA256AESGCM),
        ("rsaEncryptionOAEPSHA384", SecKeyAlgorithm.rsaEncryptionOAEPSHA384),
        ("rsaEncryptionOAEPSHA384AESGCM", SecKeyAlgorithm.rsaEncryptionOAEPSHA384AESGCM),
        ("rsaEncryptionOAEPSHA512", SecKeyAlgorithm.rsaEncryptionOAEPSHA512),
        ("rsaEncryptionOAEPSHA512AESGCM", SecKeyAlgorithm.rsaEncryptionOAEPSHA512AESGCM),
        ("rsaEncryptionPKCS1", SecKeyAlgorithm.rsaEncryptionPKCS1),
        ("rsaEncryptionRaw", SecKeyAlgorithm.rsaEncryptionRaw),
        ("rsaSignatureDigestPKCS1v15Raw", SecKeyAlgorithm.rsaSignatureDigestPKCS1v15Raw),
        ("rsaSignatureDigestPKCS1v15SHA1", SecKeyAlgorithm.rsaSignatureDigestPKCS1v15SHA1),
        ("rsaSignatureDigestPKCS1v15SHA224", SecKeyAlgorithm.rsaSignatureDigestPKCS1v15SHA224),
        ("rsaSignatureDigestPKCS1v15SHA256", SecKeyAlgorithm.rsaSignatureDigestPKCS1v15SHA256),
        ("rsaSignatureDigestPKCS1v15SHA384", SecKeyAlgorithm.rsaSignatureDigestPKCS1v15SHA384),
        ("rsaSignatureDigestPKCS1v15SHA512", SecKeyAlgorithm.rsaSignatureDigestPKCS1v15SHA512),
        ("rsaSignatureDigestPSSSHA1", SecKeyAlgorithm.rsaSignatureDigestPSSSHA1),
        ("rsaSignatureDigestPSSSHA224", SecKeyAlgorithm.rsaSignatureDigestPSSSHA224),
        ("rsaSignatureDigestPSSSHA256", SecKeyAlgorithm.rsaSignatureDigestPSSSHA256),
        ("rsaSignatureDigestPSSSHA384", SecKeyAlgorithm.rsaSignatureDigestPSSSHA384),
        ("rsaSignatureDigestPSSSHA512", SecKeyAlgorithm.rsaSignatureDigestPSSSHA512),
        ("rsaSignatureMessagePKCS1v15SHA1", SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA1),
        ("rsaSignatureMessagePKCS1v15SHA224", SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA224),
        ("rsaSignatureMessagePKCS1v15SHA256", SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256),
        ("rsaSignatureMessagePKCS1v15SHA384", SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA384),
        ("rsaSignatureMessagePKCS1v15SHA512", SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA512),
        ("rsaSignatureMessagePSSSHA1", SecKeyAlgorithm.rsaSignatureMessagePSSSHA1),
        ("rsaSignatureMessagePSSSHA224", SecKeyAlgorithm.rsaSignatureMessagePSSSHA224),
        ("rsaSignatureMessagePSSSHA256", SecKeyAlgorithm.rsaSignatureMessagePSSSHA256),
        ("rsaSignatureMessagePSSSHA384", SecKeyAlgorithm.rsaSignatureMessagePSSSHA384),
        ("rsaSignatureMessagePSSSHA512", SecKeyAlgorithm.rsaSignatureMessagePSSSHA512),
        ("rsaSignatureRaw", SecKeyAlgorithm.rsaSignatureRaw)
    ]

    if #available(macOS 14.0, iOS 17.0, *) {
        algorithms.append(("ecdsaSignatureDigestRFC4754", SecKeyAlgorithm.ecdsaSignatureDigestRFC4754))
        algorithms.append(("ecdsaSignatureDigestRFC4754SHA1", SecKeyAlgorithm.ecdsaSignatureDigestRFC4754SHA1))
        algorithms.append(("ecdsaSignatureDigestRFC4754SHA224", SecKeyAlgorithm.ecdsaSignatureDigestRFC4754SHA224))
        algorithms.append(("ecdsaSignatureDigestRFC4754SHA256", SecKeyAlgorithm.ecdsaSignatureDigestRFC4754SHA256))
        algorithms.append(("ecdsaSignatureDigestRFC4754SHA384", SecKeyAlgorithm.ecdsaSignatureDigestRFC4754SHA384))
        algorithms.append(("ecdsaSignatureDigestRFC4754SHA512", SecKeyAlgorithm.ecdsaSignatureDigestRFC4754SHA512))
        algorithms.append(("ecdsaSignatureMessageRFC4754SHA1", SecKeyAlgorithm.ecdsaSignatureMessageRFC4754SHA1))
        algorithms.append(("ecdsaSignatureMessageRFC4754SHA224", SecKeyAlgorithm.ecdsaSignatureMessageRFC4754SHA224))
        algorithms.append(("ecdsaSignatureMessageRFC4754SHA256", SecKeyAlgorithm.ecdsaSignatureMessageRFC4754SHA256))
        algorithms.append(("ecdsaSignatureMessageRFC4754SHA384", SecKeyAlgorithm.ecdsaSignatureMessageRFC4754SHA384))
        algorithms.append(("ecdsaSignatureMessageRFC4754SHA512", SecKeyAlgorithm.ecdsaSignatureMessageRFC4754SHA512))
    }

    return algorithms
}

func signatureInput(for algorithmName: String) -> Data {
    var length = 32
    if algorithmName.contains("Digest") {
        if algorithmName.hasSuffix("SHA1") {
            length = 20
        } else if algorithmName.hasSuffix("SHA224") {
            length = 28
        } else if algorithmName.hasSuffix("SHA256") {
            length = 32
        } else if algorithmName.hasSuffix("SHA384") {
            length = 48
        } else if algorithmName.hasSuffix("SHA512") {
            length = 64
        }
    }
    return Data(repeating: 0x42, count: length)
}

func keyExchangeParameters(for algorithmName: String) -> [String: Any] {
    var parameters: [String: Any] = [:]
    if algorithmName.contains("X963") {
        let requestedSizeKey = SecKeyKeyExchangeParameter.requestedSize.rawValue
        parameters[requestedSizeKey as String] = 32
    }
    return parameters
}

func markRoundtrip(
    rows: inout [Row],
    algorithm: String,
    operation: String,
    key: String,
    result: String,
    error: String = ""
) {
    var foundIndex: Int?
    for (index, row) in rows.enumerated() {
        if row.algorithm == algorithm && row.operation == operation && row.key == key {
            foundIndex = index
            break
        }
    }

    guard let index = foundIndex, index >= 0, index < rows.count else {
        return
    }

    rows[index].roundtrip = result
    if error.isEmpty == false {
        rows[index].error = error
    }
}

func algorithmMatrixRows(
    privateKey: SecKey,
    publicKey: SecKey,
    candidate: KeyCandidate,
    accessControl: String
) -> (rows: [Row], tested: Int, supported: Int) {
    let operations: [(name: String, operation: SecKeyOperationType)] = [
        ("sign", .sign),
        ("verify", .verify),
        ("encrypt", .encrypt),
        ("decrypt", .decrypt),
        ("keyExchange", .keyExchange)
    ]
    let keyEntries: [(name: String, key: SecKey)] = [
        ("private", privateKey),
        ("public", publicKey)
    ]
    let algorithms = allSecKeyAlgorithms()

    var rows: [Row] = []
    var tested = 0
    var supportedCount = 0

    for algorithm in algorithms {
        for operation in operations {
            for keyEntry in keyEntries {
                let isSupported = SecKeyIsAlgorithmSupported(
                    keyEntry.key,
                    operation.operation,
                    algorithm.1
                )
                if isSupported {
                    supportedCount += 1
                }
                tested += 1
                rows.append(
                    Row(
                        api: "SecKey",
                        type: candidate.displayName,
                        size: String(candidate.keySize),
                        accessControl: accessControl,
                        created: "yes",
                        error: "",
                        algorithm: algorithm.0,
                        operation: operation.name,
                        key: keyEntry.name,
                        supported: isSupported ? "yes" : "no",
                        roundtrip: ""
                    )
                )
            }
        }
    }

    var softwarePrivateKey: SecKey?
    var softwarePublicKey: SecKey?
    var softwareError = ""

    if candidate.isEC {
        var softwareKeyError: Unmanaged<CFError>?
        let softwareAttributes: [String: Any] = [
            kSecAttrKeyType as String: candidate.keyType,
            kSecAttrKeySizeInBits as String: candidate.keySize
        ]
        softwarePrivateKey = SecKeyCreateRandomKey(
            softwareAttributes as CFDictionary,
            &softwareKeyError
        )
        if softwarePrivateKey == nil {
            let message = describe(takeError(softwareKeyError))
            softwareError = message.isEmpty ? "software key generation failed" : message
        } else if let softwarePrivate = softwarePrivateKey {
            softwarePublicKey = SecKeyCopyPublicKey(softwarePrivate)
            if softwarePublicKey == nil {
                softwareError = "software public key unavailable"
            }
        }
    }

    for algorithm in algorithms {
        let algorithmName = algorithm.0
        let secKeyAlgorithm = algorithm.1

        let signSupported = SecKeyIsAlgorithmSupported(privateKey, .sign, secKeyAlgorithm)
        let verifySupported = SecKeyIsAlgorithmSupported(publicKey, .verify, secKeyAlgorithm)
        if signSupported && verifySupported {
            if algorithmName.contains("Raw") {
                markRoundtrip(
                    rows: &rows,
                    algorithm: algorithmName,
                    operation: "sign",
                    key: "private",
                    result: "skipped"
                )
            } else {
                let message = signatureInput(for: algorithmName)
                var signatureError: Unmanaged<CFError>?
                if let signature = SecKeyCreateSignature(
                    privateKey,
                    secKeyAlgorithm,
                    cfData(message),
                    &signatureError
                ) {
                    var verifyError: Unmanaged<CFError>?
                    let verified = SecKeyVerifySignature(
                        publicKey,
                        secKeyAlgorithm,
                        cfData(message),
                        signature,
                        &verifyError
                    )
                    if verified {
                        markRoundtrip(
                            rows: &rows,
                            algorithm: algorithmName,
                            operation: "sign",
                            key: "private",
                            result: "yes"
                        )
                    } else {
                        var messageText = describe(takeError(verifyError))
                        if messageText.isEmpty {
                            messageText = "verify returned false"
                        }
                        markRoundtrip(
                            rows: &rows,
                            algorithm: algorithmName,
                            operation: "sign",
                            key: "private",
                            result: "no",
                            error: messageText
                        )
                    }
                } else {
                    var messageText = describe(takeError(signatureError))
                    if messageText.isEmpty {
                        messageText = "signature creation failed"
                    }
                    markRoundtrip(
                        rows: &rows,
                        algorithm: algorithmName,
                        operation: "sign",
                        key: "private",
                        result: "no",
                        error: messageText
                    )
                }
            }
        }

        let encryptSupported = SecKeyIsAlgorithmSupported(publicKey, .encrypt, secKeyAlgorithm)
        let decryptSupported = SecKeyIsAlgorithmSupported(privateKey, .decrypt, secKeyAlgorithm)
        if encryptSupported && decryptSupported {
            if algorithmName.contains("Raw") {
                markRoundtrip(
                    rows: &rows,
                    algorithm: algorithmName,
                    operation: "encrypt",
                    key: "public",
                    result: "skipped"
                )
            } else {
                let plaintext = Data(repeating: 0x41, count: 16)
                var encryptionError: Unmanaged<CFError>?
                if let ciphertext = SecKeyCreateEncryptedData(
                    publicKey,
                    secKeyAlgorithm,
                    cfData(plaintext),
                    &encryptionError
                ) {
                    var decryptionError: Unmanaged<CFError>?
                    if let decrypted = SecKeyCreateDecryptedData(
                        privateKey,
                        secKeyAlgorithm,
                        ciphertext,
                        &decryptionError
                    ) {
                        let matched = (decrypted as Data) == plaintext
                        var messageText = ""
                        if matched == false {
                            messageText = "decrypted data differs from plaintext"
                        }
                        markRoundtrip(
                            rows: &rows,
                            algorithm: algorithmName,
                            operation: "encrypt",
                            key: "public",
                            result: matched ? "yes" : "no",
                            error: messageText
                        )
                    } else {
                        var messageText = describe(takeError(decryptionError))
                        if messageText.isEmpty {
                            messageText = "decryption failed"
                        }
                        markRoundtrip(
                            rows: &rows,
                            algorithm: algorithmName,
                            operation: "encrypt",
                            key: "public",
                            result: "no",
                            error: messageText
                        )
                    }
                } else {
                    var messageText = describe(takeError(encryptionError))
                    if messageText.isEmpty {
                        messageText = "encryption failed"
                    }
                    markRoundtrip(
                        rows: &rows,
                        algorithm: algorithmName,
                        operation: "encrypt",
                        key: "public",
                        result: "no",
                        error: messageText
                    )
                }
            }
        }

        let keyExchangeSupported = SecKeyIsAlgorithmSupported(
            privateKey,
            .keyExchange,
            secKeyAlgorithm
        )
        if keyExchangeSupported {
            if candidate.isEC == false {
                markRoundtrip(
                    rows: &rows,
                    algorithm: algorithmName,
                    operation: "keyExchange",
                    key: "private",
                    result: "skipped"
                )
            } else if let softwarePrivate = softwarePrivateKey,
                      let softwarePublic = softwarePublicKey {
                let parameters = keyExchangeParameters(for: algorithmName)
                var firstError: Unmanaged<CFError>?
                let firstSecret = SecKeyCopyKeyExchangeResult(
                    privateKey,
                    secKeyAlgorithm,
                    softwarePublic,
                    parameters as CFDictionary,
                    &firstError
                )
                var secondError: Unmanaged<CFError>?
                let secondSecret = SecKeyCopyKeyExchangeResult(
                    softwarePrivate,
                    secKeyAlgorithm,
                    publicKey,
                    parameters as CFDictionary,
                    &secondError
                )

                if let firstSecret = firstSecret, let secondSecret = secondSecret {
                    let matched = (firstSecret as Data) == (secondSecret as Data)
                    var messageText = ""
                    if matched == false {
                        messageText = "shared secrets differ"
                    }
                    markRoundtrip(
                        rows: &rows,
                        algorithm: algorithmName,
                        operation: "keyExchange",
                        key: "private",
                        result: matched ? "yes" : "no",
                        error: messageText
                    )
                } else {
                    var messageText = describe(takeError(firstError))
                    if messageText.isEmpty {
                        messageText = describe(takeError(secondError))
                    }
                    if messageText.isEmpty {
                        messageText = "key exchange failed"
                    }
                    markRoundtrip(
                        rows: &rows,
                        algorithm: algorithmName,
                        operation: "keyExchange",
                        key: "private",
                        result: "no",
                        error: messageText
                    )
                }
            } else {
                let messageText = softwareError.isEmpty
                    ? "software key unavailable"
                    : softwareError
                markRoundtrip(
                    rows: &rows,
                    algorithm: algorithmName,
                    operation: "keyExchange",
                    key: "private",
                    result: "no",
                    error: messageText
                )
            }
        }
    }

    return (rows, tested, supportedCount)
}

func probeSecKeyRows(_ collector: RowCollector) {
    let variants = ["none", "privateKeyUsage"]

    for candidate in allKeyCandidates() {
        var createdKeys: [String: SecKey] = [:]

        for variant in variants {
            var attributes: [String: Any] = [
                kSecAttrKeyType as String: candidate.keyType,
                kSecAttrKeySizeInBits as String: candidate.keySize,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
            ]

            if variant == "privateKeyUsage" {
                let accessControlResult = makePrivateKeyUsageAccessControl()
                guard let acl = accessControlResult.acl else {
                    collector.add(
                        api: "SecKey",
                        type: candidate.displayName,
                        size: String(candidate.keySize),
                        accessControl: variant,
                        created: "no",
                        error: accessControlResult.error,
                        operation: "create",
                        supported: "no"
                    )
                    continue
                }
                attributes[kSecPrivateKeyAttrs as String] = [
                    kSecAttrAccessControl as String: acl
                ]
            }

            var creationError: Unmanaged<CFError>?
            if let privateKey = SecKeyCreateRandomKey(
                attributes as CFDictionary,
                &creationError
            ) {
                createdKeys[variant] = privateKey
                collector.add(
                    api: "SecKey",
                    type: candidate.displayName,
                    size: String(candidate.keySize),
                    accessControl: variant,
                    created: "yes",
                    operation: "create",
                    supported: "yes"
                )
            } else {
                var messageText = describe(takeError(creationError))
                if messageText.isEmpty {
                    messageText = "key creation failed"
                }
                collector.add(
                    api: "SecKey",
                    type: candidate.displayName,
                    size: String(candidate.keySize),
                    accessControl: variant,
                    created: "no",
                    error: messageText,
                    operation: "create",
                    supported: "no"
                )
            }
        }

        for variant in variants {
            guard let privateKey = createdKeys[variant] else {
                continue
            }

            if let attributes = SecKeyCopyAttributes(privateKey) as? [String: Any] {
                let tokenID = attributes[kSecAttrTokenID as String] as? String
                let inSecureEnclave = tokenID == (kSecAttrTokenIDSecureEnclave as String)
                var messageText = ""
                if inSecureEnclave == false {
                    messageText = "secure enclave token id missing"
                }
                collector.add(
                    api: "SecKey",
                    type: candidate.displayName,
                    size: String(candidate.keySize),
                    accessControl: variant,
                    created: "yes",
                    error: messageText,
                    operation: "attributes",
                    supported: inSecureEnclave ? "yes" : "no"
                )
            } else {
                collector.add(
                    api: "SecKey",
                    type: candidate.displayName,
                    size: String(candidate.keySize),
                    accessControl: variant,
                    created: "yes",
                    error: "SecKeyCopyAttributes returned nil",
                    operation: "attributes",
                    supported: "no"
                )
            }

            var representationError: Unmanaged<CFError>?
            if let exported = SecKeyCopyExternalRepresentation(
                privateKey,
                &representationError
            ) {
                _ = exported
                collector.add(
                    api: "SecKey",
                    type: candidate.displayName,
                    size: String(candidate.keySize),
                    accessControl: variant,
                    created: "yes",
                    error: "EXPORTED (unexpected)",
                    operation: "externalRepresentation",
                    supported: "yes"
                )
            } else {
                var messageText = describe(takeError(representationError))
                if messageText.isEmpty {
                    messageText = "SecKeyCopyExternalRepresentation returned nil"
                }
                collector.add(
                    api: "SecKey",
                    type: candidate.displayName,
                    size: String(candidate.keySize),
                    accessControl: variant,
                    created: "yes",
                    error: messageText,
                    operation: "externalRepresentation",
                    supported: "no"
                )
            }
        }

        var matrixVariant: String?
        if createdKeys["privateKeyUsage"] != nil {
            matrixVariant = "privateKeyUsage"
        } else if createdKeys["none"] != nil {
            matrixVariant = "none"
        }

        if let variant = matrixVariant, let privateKey = createdKeys[variant] {
            guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
                collector.add(
                    api: "SecKey",
                    type: candidate.displayName,
                    size: String(candidate.keySize),
                    accessControl: variant,
                    created: "yes",
                    error: "SecKeyCopyPublicKey returned nil",
                    operation: "create",
                    supported: "no"
                )
                continue
            }

            let matrixResult = algorithmMatrixRows(
                privateKey: privateKey,
                publicKey: publicKey,
                candidate: candidate,
                accessControl: variant
            )
            collector.rows.append(contentsOf: matrixResult.rows)

            collector.add(
                api: "SecKey",
                type: candidate.displayName,
                size: String(candidate.keySize),
                accessControl: variant,
                created: "yes",
                error: "tested \(matrixResult.tested) pairs, \(matrixResult.supported) supported",
                algorithm: "(matrix summary)",
                operation: "matrix",
                supported: matrixResult.supported > 0 ? "yes" : "no"
            )
        }
    }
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

#if canImport(CryptoKit)
// CryptoKit docs: https://developer.apple.com/documentation/cryptokit/secureenclave/p256
@available(macOS 10.15, iOS 13.0, *)
func probeCryptoKitP256Signing(_ collector: RowCollector) {
    let typeName = "SecureEnclave.P256.Signing"

    for variant in ["default", "privateKeyUsage"] {
        var accessControl: SecAccessControl?
        if variant == "privateKeyUsage" {
            let accessControlResult = makePrivateKeyUsageAccessControl()
            guard let acl = accessControlResult.acl else {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "no",
                    error: accessControlResult.error,
                    operation: "generate",
                    supported: "no"
                )
                continue
            }
            accessControl = acl
        }

        do {
            let key: SecureEnclave.P256.Signing.PrivateKey
            if let accessControl = accessControl {
                key = try SecureEnclave.P256.Signing.PrivateKey(
                    accessControl: accessControl
                )
            } else {
                key = try SecureEnclave.P256.Signing.PrivateKey()
            }

            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "yes",
                operation: "generate",
                supported: "yes"
            )

            do {
                let message = Data(repeating: 0x42, count: 32)
                let signature = try key.signature(for: message)
                let valid = key.publicKey.isValidSignature(signature, for: message)
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: valid ? "" : "signature verification returned false",
                    algorithm: "ECDSA-P256",
                    operation: "sign+verify",
                    key: "private",
                    supported: valid ? "yes" : "no",
                    roundtrip: valid ? "yes" : "no"
                )
            } catch {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: describe(error),
                    algorithm: "ECDSA-P256",
                    operation: "sign+verify",
                    key: "private",
                    supported: "no",
                    roundtrip: "no"
                )
            }
        } catch {
            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "no",
                error: describe(error),
                operation: "generate",
                supported: "no"
            )
        }
    }
}

@available(macOS 10.15, iOS 13.0, *)
func probeCryptoKitP256KeyAgreement(_ collector: RowCollector) {
    let typeName = "SecureEnclave.P256.KeyAgreement"

    for variant in ["default", "privateKeyUsage"] {
        var accessControl: SecAccessControl?
        if variant == "privateKeyUsage" {
            let accessControlResult = makePrivateKeyUsageAccessControl()
            guard let acl = accessControlResult.acl else {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "no",
                    error: accessControlResult.error,
                    operation: "generate",
                    supported: "no"
                )
                continue
            }
            accessControl = acl
        }

        do {
            let key: SecureEnclave.P256.KeyAgreement.PrivateKey
            if let accessControl = accessControl {
                key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                    accessControl: accessControl
                )
            } else {
                key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
            }

            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "yes",
                operation: "generate",
                supported: "yes"
            )

            do {
                let softwareKey = P256.KeyAgreement.PrivateKey()
                let firstSecret = try key.sharedSecretFromKeyAgreement(
                    with: softwareKey.publicKey
                )
                let secondSecret = try softwareKey.sharedSecretFromKeyAgreement(
                    with: key.publicKey
                )
                let firstData = firstSecret.withUnsafeBytes { Data($0) }
                let secondData = secondSecret.withUnsafeBytes { Data($0) }
                let matched = firstData == secondData
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: matched ? "" : "shared secrets differ",
                    algorithm: "ECDH-P256",
                    operation: "keyAgreement",
                    key: "private",
                    supported: matched ? "yes" : "no",
                    roundtrip: matched ? "yes" : "no"
                )
            } catch {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: describe(error),
                    algorithm: "ECDH-P256",
                    operation: "keyAgreement",
                    key: "private",
                    supported: "no",
                    roundtrip: "no"
                )
            }
        } catch {
            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "no",
                error: describe(error),
                operation: "generate",
                supported: "no"
            )
        }
    }
}

func addPostQuantumUnavailableRows(_ collector: RowCollector, reason: String) {
    let types = [
        "SecureEnclave.MLKEM768",
        "SecureEnclave.MLKEM1024",
        "SecureEnclave.MLDSA65",
        "SecureEnclave.MLDSA87"
    ]

    for typeName in types {
        collector.add(
            api: "CryptoKit",
            type: typeName,
            created: "no",
            error: reason,
            operation: "generate",
            supported: "no"
        )
    }
}

#if compiler(>=6.2)
// CryptoKit docs: https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem768
@available(macOS 26.0, iOS 26.0, macCatalyst 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
func probeSecureEnclaveMLKEM768(_ collector: RowCollector) {
    let typeName = "SecureEnclave.MLKEM768"

    for variant in ["default", "privateKeyUsage"] {
        var accessControl: SecAccessControl?
        if variant == "privateKeyUsage" {
            let accessControlResult = makePrivateKeyUsageAccessControl()
            guard let acl = accessControlResult.acl else {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "no",
                    error: accessControlResult.error,
                    operation: "generate",
                    supported: "no"
                )
                continue
            }
            accessControl = acl
        }

        do {
            let key: SecureEnclave.MLKEM768.PrivateKey
            if let accessControl = accessControl {
                key = try SecureEnclave.MLKEM768.PrivateKey(
                    accessControl: accessControl
                )
            } else {
                key = try SecureEnclave.MLKEM768.PrivateKey.generate()
            }

            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "yes",
                operation: "generate",
                supported: "yes"
            )

            do {
                let result = try key.publicKey.encapsulate()
                let recovered = try key.decapsulate(result.encapsulated)
                let sharedData = result.sharedSecret.withUnsafeBytes { Data($0) }
                let recoveredData = recovered.withUnsafeBytes { Data($0) }
                let matched = sharedData == recoveredData
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: matched ? "" : "shared secrets differ",
                    algorithm: "ML-KEM-768",
                    operation: "encapsulate+decapsulate",
                    key: "private",
                    supported: matched ? "yes" : "no",
                    roundtrip: matched ? "yes" : "no"
                )
            } catch {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: describe(error),
                    algorithm: "ML-KEM-768",
                    operation: "encapsulate+decapsulate",
                    key: "private",
                    supported: "no",
                    roundtrip: "no"
                )
            }
        } catch {
            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "no",
                error: describe(error),
                operation: "generate",
                supported: "no"
            )
        }
    }
}

@available(macOS 26.0, iOS 26.0, macCatalyst 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
func probeSecureEnclaveMLKEM1024(_ collector: RowCollector) {
    let typeName = "SecureEnclave.MLKEM1024"

    for variant in ["default", "privateKeyUsage"] {
        var accessControl: SecAccessControl?
        if variant == "privateKeyUsage" {
            let accessControlResult = makePrivateKeyUsageAccessControl()
            guard let acl = accessControlResult.acl else {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "no",
                    error: accessControlResult.error,
                    operation: "generate",
                    supported: "no"
                )
                continue
            }
            accessControl = acl
        }

        do {
            let key: SecureEnclave.MLKEM1024.PrivateKey
            if let accessControl = accessControl {
                key = try SecureEnclave.MLKEM1024.PrivateKey(
                    accessControl: accessControl
                )
            } else {
                key = try SecureEnclave.MLKEM1024.PrivateKey.generate()
            }

            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "yes",
                operation: "generate",
                supported: "yes"
            )

            do {
                let result = try key.publicKey.encapsulate()
                let recovered = try key.decapsulate(result.encapsulated)
                let sharedData = result.sharedSecret.withUnsafeBytes { Data($0) }
                let recoveredData = recovered.withUnsafeBytes { Data($0) }
                let matched = sharedData == recoveredData
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: matched ? "" : "shared secrets differ",
                    algorithm: "ML-KEM-1024",
                    operation: "encapsulate+decapsulate",
                    key: "private",
                    supported: matched ? "yes" : "no",
                    roundtrip: matched ? "yes" : "no"
                )
            } catch {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: describe(error),
                    algorithm: "ML-KEM-1024",
                    operation: "encapsulate+decapsulate",
                    key: "private",
                    supported: "no",
                    roundtrip: "no"
                )
            }
        } catch {
            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "no",
                error: describe(error),
                operation: "generate",
                supported: "no"
            )
        }
    }
}

@available(macOS 26.0, iOS 26.0, macCatalyst 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
func probeSecureEnclaveMLDSA65(_ collector: RowCollector) {
    let typeName = "SecureEnclave.MLDSA65"

    for variant in ["default", "privateKeyUsage"] {
        var accessControl: SecAccessControl?
        if variant == "privateKeyUsage" {
            let accessControlResult = makePrivateKeyUsageAccessControl()
            guard let acl = accessControlResult.acl else {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "no",
                    error: accessControlResult.error,
                    operation: "generate",
                    supported: "no"
                )
                continue
            }
            accessControl = acl
        }

        do {
            let key: SecureEnclave.MLDSA65.PrivateKey
            if let accessControl = accessControl {
                key = try SecureEnclave.MLDSA65.PrivateKey(
                    accessControl: accessControl
                )
            } else {
                key = try SecureEnclave.MLDSA65.PrivateKey()
            }

            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "yes",
                operation: "generate",
                supported: "yes"
            )

            do {
                let message = Data(repeating: 0x42, count: 32)
                let signature: Data = try key.signature(for: message)
                let valid = key.publicKey.isValidSignature(signature, for: message)
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: valid ? "" : "signature verification returned false",
                    algorithm: "ML-DSA-65",
                    operation: "sign+verify",
                    key: "private",
                    supported: valid ? "yes" : "no",
                    roundtrip: valid ? "yes" : "no"
                )
            } catch {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: describe(error),
                    algorithm: "ML-DSA-65",
                    operation: "sign+verify",
                    key: "private",
                    supported: "no",
                    roundtrip: "no"
                )
            }
        } catch {
            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "no",
                error: describe(error),
                operation: "generate",
                supported: "no"
            )
        }
    }
}

@available(macOS 26.0, iOS 26.0, macCatalyst 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
func probeSecureEnclaveMLDSA87(_ collector: RowCollector) {
    let typeName = "SecureEnclave.MLDSA87"

    for variant in ["default", "privateKeyUsage"] {
        var accessControl: SecAccessControl?
        if variant == "privateKeyUsage" {
            let accessControlResult = makePrivateKeyUsageAccessControl()
            guard let acl = accessControlResult.acl else {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "no",
                    error: accessControlResult.error,
                    operation: "generate",
                    supported: "no"
                )
                continue
            }
            accessControl = acl
        }

        do {
            let key: SecureEnclave.MLDSA87.PrivateKey
            if let accessControl = accessControl {
                key = try SecureEnclave.MLDSA87.PrivateKey(
                    accessControl: accessControl
                )
            } else {
                key = try SecureEnclave.MLDSA87.PrivateKey()
            }

            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "yes",
                operation: "generate",
                supported: "yes"
            )

            do {
                let message = Data(repeating: 0x42, count: 32)
                let signature: Data = try key.signature(for: message)
                let valid = key.publicKey.isValidSignature(signature, for: message)
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: valid ? "" : "signature verification returned false",
                    algorithm: "ML-DSA-87",
                    operation: "sign+verify",
                    key: "private",
                    supported: valid ? "yes" : "no",
                    roundtrip: valid ? "yes" : "no"
                )
            } catch {
                collector.add(
                    api: "CryptoKit",
                    type: typeName,
                    accessControl: variant,
                    created: "yes",
                    error: describe(error),
                    algorithm: "ML-DSA-87",
                    operation: "sign+verify",
                    key: "private",
                    supported: "no",
                    roundtrip: "no"
                )
            }
        } catch {
            collector.add(
                api: "CryptoKit",
                type: typeName,
                accessControl: variant,
                created: "no",
                error: describe(error),
                operation: "generate",
                supported: "no"
            )
        }
    }
}
#endif

func cryptoKitProbeRows(_ collector: RowCollector) {
    if #available(macOS 10.15, iOS 13.0, *) {
        let available = SecureEnclave.isAvailable
        collector.add(
            api: "CryptoKit",
            type: "SecureEnclave",
            operation: "isAvailable",
            supported: available ? "yes" : "no"
        )

        if available == false {
            return
        }

        probeCryptoKitP256Signing(collector)
        probeCryptoKitP256KeyAgreement(collector)

        #if compiler(>=6.2)
        if #available(
            macOS 26.0,
            iOS 26.0,
            macCatalyst 26.0,
            tvOS 26.0,
            watchOS 26.0,
            visionOS 26.0,
            *
        ) {
            probeSecureEnclaveMLKEM768(collector)
            probeSecureEnclaveMLKEM1024(collector)
            probeSecureEnclaveMLDSA65(collector)
            probeSecureEnclaveMLDSA87(collector)
        } else {
            addPostQuantumUnavailableRows(collector, reason: "OS older than 26.0")
        }
        #else
        addPostQuantumUnavailableRows(collector, reason: "not compiled (compiler<6.2)")
        #endif
    } else {
        collector.add(
            api: "CryptoKit",
            type: "SecureEnclave",
            created: "no",
            error: "OS older than macOS 10.15 / iOS 13.0",
            operation: "isAvailable",
            supported: "no"
        )
    }
}
#endif

func runSecureEnclaveProbe(tsv: Bool = false, includeUnsupported: Bool = false) -> String {
    let collector = RowCollector()

    probeSecKeyRows(collector)

    #if canImport(CryptoKit)
    cryptoKitProbeRows(collector)
    #endif

    var lines = reportHeader()
    lines.append(contentsOf: tableLines(
        rows: collector.rows,
        tsv: tsv,
        includeUnsupported: includeUnsupported
    ))
    lines.append(contentsOf: summaryLines(rows: collector.rows))

    let hasMissingEntitlement = collector.rows.contains { row in
        row.error.contains("-34018")
    }
    if hasMissingEntitlement {
        lines.append("# NOTE: -34018 = missing entitlement; run from a signed app target (see README)")
    }

    return lines.joined(separator: "\n")
}

#if os(macOS) && !SE_PROBE_LIBRARY
let arguments = CommandLine.arguments
let tsvRequested = arguments.contains("--tsv")
let allRequested = arguments.contains("--all")
print(runSecureEnclaveProbe(tsv: tsvRequested, includeUnsupported: allRequested))
exit(0)
#endif
