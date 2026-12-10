import Foundation
import Security

// SecKey constants below are from SecKey.h / SecItem.h in
// https://github.com/apple-oss-distributions/Security/tree/Security-61901.120.67

struct KeyCandidate {
    let displayName: String
    let keyType: CFString
    let keySize: Int
    let isEC: Bool
}

struct Outcome {
    var result: String
    var error: String = ""
}

struct SoftwarePeer {
    var privateKey: SecKey?
    var publicKey: SecKey?
    var error = ""
}

func allKeyCandidates() -> [KeyCandidate] {
    var candidates: [KeyCandidate] = [
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 192, isEC: true),
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 224, isEC: true),
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 256, isEC: true),
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 384, isEC: true),
        KeyCandidate(displayName: "ECSECPrimeRandom", keyType: kSecAttrKeyTypeECSECPrimeRandom, keySize: 521, isEC: true),
        KeyCandidate(displayName: "EC", keyType: kSecAttrKeyTypeEC, keySize: 256, isEC: true),
        KeyCandidate(displayName: "EC", keyType: kSecAttrKeyTypeEC, keySize: 384, isEC: true),
        KeyCandidate(displayName: "RSA", keyType: kSecAttrKeyTypeRSA, keySize: 1024, isEC: false),
        KeyCandidate(displayName: "RSA", keyType: kSecAttrKeyTypeRSA, keySize: 2048, isEC: false),
        KeyCandidate(displayName: "RSA", keyType: kSecAttrKeyTypeRSA, keySize: 3072, isEC: false),
        KeyCandidate(displayName: "RSA", keyType: kSecAttrKeyTypeRSA, keySize: 4096, isEC: false)
    ]

    #if os(macOS)
    candidates.append(KeyCandidate(displayName: "ECDSA(deprecated)", keyType: kSecAttrKeyTypeECDSA, keySize: 256, isEC: true))
    candidates.append(KeyCandidate(displayName: "ECDSA(deprecated)", keyType: kSecAttrKeyTypeECDSA, keySize: 384, isEC: true))
    candidates.append(KeyCandidate(displayName: "DSA", keyType: kSecAttrKeyTypeDSA, keySize: 1024, isEC: false))
    candidates.append(KeyCandidate(displayName: "DSA", keyType: kSecAttrKeyTypeDSA, keySize: 2048, isEC: false))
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

func signRoundtrip(
    privateKey: SecKey,
    publicKey: SecKey,
    algorithmName: String,
    algorithm: SecKeyAlgorithm
) -> Outcome? {
    let signSupported = SecKeyIsAlgorithmSupported(privateKey, .sign, algorithm)
    let verifySupported = SecKeyIsAlgorithmSupported(publicKey, .verify, algorithm)
    guard signSupported && verifySupported else {
        return nil
    }
    if algorithmName.contains("Raw") {
        return Outcome(result: "skipped")
    }
    let message = signatureInput(for: algorithmName)
    var signatureError: Unmanaged<CFError>?
    guard let signature = SecKeyCreateSignature(
        privateKey,
        algorithm,
        message as CFData,
        &signatureError
    ) else {
        let messageText = describe(signatureError?.takeRetainedValue(), orElse: "signature creation failed")
        return Outcome(result: "no", error: messageText)
    }
    var verifyError: Unmanaged<CFError>?
    let verified = SecKeyVerifySignature(
        publicKey,
        algorithm,
        message as CFData,
        signature,
        &verifyError
    )
    if verified {
        return Outcome(result: "yes")
    }
    let messageText = describe(verifyError?.takeRetainedValue(), orElse: "verify returned false")
    return Outcome(result: "no", error: messageText)
}

func encryptRoundtrip(
    privateKey: SecKey,
    publicKey: SecKey,
    algorithmName: String,
    algorithm: SecKeyAlgorithm
) -> Outcome? {
    let encryptSupported = SecKeyIsAlgorithmSupported(publicKey, .encrypt, algorithm)
    let decryptSupported = SecKeyIsAlgorithmSupported(privateKey, .decrypt, algorithm)
    guard encryptSupported && decryptSupported else {
        return nil
    }
    if algorithmName.contains("Raw") {
        return Outcome(result: "skipped")
    }
    let plaintext = Data(repeating: 0x41, count: 16)
    var encryptionError: Unmanaged<CFError>?
    guard let ciphertext = SecKeyCreateEncryptedData(
        publicKey,
        algorithm,
        plaintext as CFData,
        &encryptionError
    ) else {
        let messageText = describe(encryptionError?.takeRetainedValue(), orElse: "encryption failed")
        return Outcome(result: "no", error: messageText)
    }
    var decryptionError: Unmanaged<CFError>?
    guard let decrypted = SecKeyCreateDecryptedData(
        privateKey,
        algorithm,
        ciphertext,
        &decryptionError
    ) else {
        let messageText = describe(decryptionError?.takeRetainedValue(), orElse: "decryption failed")
        return Outcome(result: "no", error: messageText)
    }
    let matched = (decrypted as Data) == plaintext
    return Outcome(
        result: matched ? "yes" : "no",
        error: matched ? "" : "decrypted data differs from plaintext"
    )
}

func keyExchangeRoundtrip(
    privateKey: SecKey,
    publicKey: SecKey,
    isEC: Bool,
    algorithmName: String,
    algorithm: SecKeyAlgorithm,
    software: SoftwarePeer
) -> Outcome? {
    let keyExchangeSupported = SecKeyIsAlgorithmSupported(
        privateKey,
        .keyExchange,
        algorithm
    )
    guard keyExchangeSupported else {
        return nil
    }
    if isEC == false {
        return Outcome(result: "skipped")
    }
    guard let softwarePrivate = software.privateKey,
          let softwarePublic = software.publicKey else {
        let messageText = software.error.isEmpty
            ? "software key unavailable"
            : software.error
        return Outcome(result: "no", error: messageText)
    }
    let parameters = keyExchangeParameters(for: algorithmName)
    var firstError: Unmanaged<CFError>?
    let firstSecret = SecKeyCopyKeyExchangeResult(
        privateKey,
        algorithm,
        softwarePublic,
        parameters as CFDictionary,
        &firstError
    )
    var secondError: Unmanaged<CFError>?
    let secondSecret = SecKeyCopyKeyExchangeResult(
        softwarePrivate,
        algorithm,
        publicKey,
        parameters as CFDictionary,
        &secondError
    )

    guard let firstSecret = firstSecret, let secondSecret = secondSecret else {
        var messageText = describe(firstError?.takeRetainedValue())
        if messageText.isEmpty {
            messageText = describe(secondError?.takeRetainedValue(), orElse: "key exchange failed")
        }
        return Outcome(result: "no", error: messageText)
    }

    let matched = (firstSecret as Data) == (secondSecret as Data)
    return Outcome(
        result: matched ? "yes" : "no",
        error: matched ? "" : "shared secrets differ"
    )
}

func makeSoftwarePeer(for candidate: KeyCandidate) -> SoftwarePeer {
    var peer = SoftwarePeer()
    guard candidate.isEC else {
        return peer
    }

    var softwareKeyError: Unmanaged<CFError>?
    let softwareAttributes: [String: Any] = [
        kSecAttrKeyType as String: candidate.keyType,
        kSecAttrKeySizeInBits as String: candidate.keySize
    ]
    let softwarePrivateKey = SecKeyCreateRandomKey(
        softwareAttributes as CFDictionary,
        &softwareKeyError
    )
    if let softwarePrivate = softwarePrivateKey {
        peer.privateKey = softwarePrivate
        peer.publicKey = SecKeyCopyPublicKey(softwarePrivate)
        if peer.publicKey == nil {
            peer.error = "software public key unavailable"
        }
    } else {
        let message = describe(softwareKeyError?.takeRetainedValue(), orElse: "software key generation failed")
        peer.error = message
    }
    return peer
}

private enum KeyRole: String { case `private`, `public` }

func algorithmMatrixRows(
    privateKey: SecKey,
    publicKey: SecKey,
    candidate: KeyCandidate,
    accessControl: String
) -> (rows: [Row], tested: Int, supported: Int) {
    let keyEntries: [(name: KeyRole, key: SecKey)] = [
        (.private, privateKey),
        (.public, publicKey)
    ]
    let algorithms = allSecKeyAlgorithms()
    let software = makeSoftwarePeer(for: candidate)

    var rows: [Row] = []
    var tested = 0
    var supportedCount = 0

    for algorithm in algorithms {
        let algorithmName = algorithm.0
        let secKeyAlgorithm = algorithm.1

        let operations: [(name: String, operation: SecKeyOperationType, roundtripKey: KeyRole?, outcome: Outcome?)] = [
            ("sign", .sign, .private, signRoundtrip(
                privateKey: privateKey,
                publicKey: publicKey,
                algorithmName: algorithmName,
                algorithm: secKeyAlgorithm
            )),
            ("verify", .verify, nil, nil),
            ("encrypt", .encrypt, .public, encryptRoundtrip(
                privateKey: privateKey,
                publicKey: publicKey,
                algorithmName: algorithmName,
                algorithm: secKeyAlgorithm
            )),
            ("decrypt", .decrypt, nil, nil),
            ("keyExchange", .keyExchange, .private, keyExchangeRoundtrip(
                privateKey: privateKey,
                publicKey: publicKey,
                isEC: candidate.isEC,
                algorithmName: algorithmName,
                algorithm: secKeyAlgorithm,
                software: software
            ))
        ]

        for operation in operations {
            for keyEntry in keyEntries {
                let isSupported = SecKeyIsAlgorithmSupported(
                    keyEntry.key,
                    operation.operation,
                    secKeyAlgorithm
                )
                if isSupported {
                    supportedCount += 1
                }
                tested += 1
                var row = Row(
                    api: "SecKey",
                    type: candidate.displayName,
                    size: String(candidate.keySize),
                    accessControl: accessControl,
                    created: "yes",
                    error: "",
                    algorithm: algorithmName,
                    operation: operation.name,
                    key: keyEntry.name.rawValue,
                    supported: isSupported ? "yes" : "no",
                    roundtrip: ""
                )

                if keyEntry.name == operation.roundtripKey, let outcome = operation.outcome {
                    row.roundtrip = outcome.result
                    if outcome.error.isEmpty == false {
                        row.error = outcome.error
                    }
                }
                rows.append(row)
            }
        }
    }

    return (rows, tested, supportedCount)
}

enum AccessVariant: String {
    case noAccessControl = "none"
    case privateKeyUsage
}

func probeSecKeyRows(_ rows: inout [Row]) {
    let variants: [AccessVariant] = [.noAccessControl, .privateKeyUsage]

    for candidate in allKeyCandidates() {
        let base = Row(
            api: "SecKey",
            type: candidate.displayName,
            size: String(candidate.keySize)
        )

        func makeRow(
            _ variant: AccessVariant,
            created: String = "",
            error: String = "",
            algorithm: String = "",
            operation: String = "",
            supported: String = ""
        ) -> Row {
            var row = base
            row.accessControl = variant.rawValue
            row.created = created
            row.error = error
            row.algorithm = algorithm
            row.operation = operation
            row.supported = supported
            return row
        }

        var createdKeys: [AccessVariant: SecKey] = [:]

        for variant in variants {
            var attributes: [String: Any] = [
                kSecAttrKeyType as String: candidate.keyType,
                kSecAttrKeySizeInBits as String: candidate.keySize,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
            ]

            if variant == .privateKeyUsage {
                let accessControlResult = makePrivateKeyUsageAccessControl()
                guard let acl = accessControlResult.acl else {
                    rows.append(makeRow(
                        variant,
                        created: "no",
                        error: accessControlResult.error,
                        operation: "create",
                        supported: "no"
                    ))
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
                rows.append(makeRow(
                    variant,
                    created: "yes",
                    operation: "create",
                    supported: "yes"
                ))
            } else {
                var messageText = describe(creationError?.takeRetainedValue())
                if messageText.isEmpty {
                    messageText = "key creation failed"
                }
                rows.append(makeRow(
                    variant,
                    created: "no",
                    error: messageText,
                    operation: "create",
                    supported: "no"
                ))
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
                rows.append(makeRow(
                    variant,
                    created: "yes",
                    error: messageText,
                    operation: "attributes",
                    supported: inSecureEnclave ? "yes" : "no"
                ))
            } else {
                rows.append(makeRow(
                    variant,
                    created: "yes",
                    error: "SecKeyCopyAttributes returned nil",
                    operation: "attributes",
                    supported: "no"
                ))
            }

            var representationError: Unmanaged<CFError>?
            if SecKeyCopyExternalRepresentation(
                privateKey,
                &representationError
            ) != nil {
                rows.append(makeRow(
                    variant,
                    created: "yes",
                    error: "EXPORTED (unexpected)",
                    operation: "externalRepresentation",
                    supported: "yes"
                ))
            } else {
                var messageText = describe(representationError?.takeRetainedValue())
                if messageText.isEmpty {
                    messageText = "SecKeyCopyExternalRepresentation returned nil"
                }
                rows.append(makeRow(
                    variant,
                    created: "yes",
                    error: messageText,
                    operation: "externalRepresentation",
                    supported: "no"
                ))
            }
        }

        var matrixVariant: AccessVariant?
        if createdKeys[.privateKeyUsage] != nil {
            matrixVariant = .privateKeyUsage
        } else if createdKeys[.noAccessControl] != nil {
            matrixVariant = .noAccessControl
        }

        if let variant = matrixVariant, let privateKey = createdKeys[variant] {
            guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
                rows.append(makeRow(
                    variant,
                    created: "yes",
                    error: "SecKeyCopyPublicKey returned nil",
                    operation: "create",
                    supported: "no"
                ))
                continue
            }

            let matrixResult = algorithmMatrixRows(
                privateKey: privateKey,
                publicKey: publicKey,
                candidate: candidate,
                accessControl: variant.rawValue
            )
            rows.append(contentsOf: matrixResult.rows)

            rows.append(makeRow(
                variant,
                created: "yes",
                error: "tested \(matrixResult.tested) pairs, \(matrixResult.supported) supported",
                algorithm: "(matrix summary)",
                operation: "matrix",
                supported: matrixResult.supported > 0 ? "yes" : "no"
            ))
        }
    }
}
