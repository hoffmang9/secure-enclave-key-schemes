import Foundation
import Security

#if canImport(CryptoKit)
import CryptoKit
#endif

// CryptoKit type and method names follow
// https://developer.apple.com/documentation/cryptokit/secureenclave
// and its P256, MLKEM768/MLKEM1024, and MLDSA65/MLDSA87 child pages.

#if canImport(CryptoKit)
struct CryptoKitProbe {
    let typeName: String
    let algorithm: String
    let operation: String
    let mismatch: String
    let makeKey: (SecAccessControl?) throws -> () throws -> Bool
}

func probeCryptoKitType(_ rows: inout [Row], _ probe: CryptoKitProbe) {
    for variant in ["default", "privateKeyUsage"] {
        var accessControl: SecAccessControl?
        if variant == "privateKeyUsage" {
            let accessControlResult = makePrivateKeyUsageAccessControl()
            guard let acl = accessControlResult.acl else {
                rows.append(Row(
                    api: "CryptoKit",
                    type: probe.typeName,
                    accessControl: variant,
                    created: "no",
                    error: accessControlResult.error,
                    operation: "generate",
                    supported: "no"
                ))
                continue
            }
            accessControl = acl
        }

        do {
            let roundTrip = try probe.makeKey(accessControl)

            rows.append(Row(
                api: "CryptoKit",
                type: probe.typeName,
                accessControl: variant,
                created: "yes",
                operation: "generate",
                supported: "yes"
            ))

            do {
                let ok = try roundTrip()
                rows.append(Row(
                    api: "CryptoKit",
                    type: probe.typeName,
                    accessControl: variant,
                    created: "yes",
                    error: ok ? "" : probe.mismatch,
                    algorithm: probe.algorithm,
                    operation: probe.operation,
                    key: "private",
                    supported: ok ? "yes" : "no",
                    roundtrip: ok ? "yes" : "no"
                ))
            } catch {
                rows.append(Row(
                    api: "CryptoKit",
                    type: probe.typeName,
                    accessControl: variant,
                    created: "yes",
                    error: describe(error),
                    algorithm: probe.algorithm,
                    operation: probe.operation,
                    key: "private",
                    supported: "no",
                    roundtrip: "no"
                ))
            }
        } catch {
            rows.append(Row(
                api: "CryptoKit",
                type: probe.typeName,
                accessControl: variant,
                created: "no",
                error: describe(error),
                operation: "generate",
                supported: "no"
            ))
        }
    }
}

// CryptoKit docs: https://developer.apple.com/documentation/cryptokit/secureenclave/p256
@available(macOS 10.15, iOS 13.0, *)
func cryptoKitProbes() -> [CryptoKitProbe] {
    [
        CryptoKitProbe(
            typeName: "SecureEnclave.P256.Signing",
            algorithm: "ECDSA-P256",
            operation: "sign+verify",
            mismatch: "signature verification returned false",
            makeKey: { accessControl in
                let key: SecureEnclave.P256.Signing.PrivateKey
                if let accessControl = accessControl {
                    key = try SecureEnclave.P256.Signing.PrivateKey(
                        accessControl: accessControl
                    )
                } else {
                    key = try SecureEnclave.P256.Signing.PrivateKey()
                }
                return {
                    let message = Data(repeating: 0x42, count: 32)
                    let signature = try key.signature(for: message)
                    return key.publicKey.isValidSignature(signature, for: message)
                }
            }
        ),
        CryptoKitProbe(
            typeName: "SecureEnclave.P256.KeyAgreement",
            algorithm: "ECDH-P256",
            operation: "keyAgreement",
            mismatch: "shared secrets differ",
            makeKey: { accessControl in
                let key: SecureEnclave.P256.KeyAgreement.PrivateKey
                if let accessControl = accessControl {
                    key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                        accessControl: accessControl
                    )
                } else {
                    key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
                }
                return {
                    let softwareKey = P256.KeyAgreement.PrivateKey()
                    let firstSecret = try key.sharedSecretFromKeyAgreement(
                        with: softwareKey.publicKey
                    )
                    let secondSecret = try softwareKey.sharedSecretFromKeyAgreement(
                        with: key.publicKey
                    )
                    let firstData = firstSecret.withUnsafeBytes { Data($0) }
                    let secondData = secondSecret.withUnsafeBytes { Data($0) }
                    return firstData == secondData
                }
            }
        )
    ]
}

func addPostQuantumUnavailableRows(_ rows: inout [Row], reason: String) {
    let types = [
        "SecureEnclave.MLKEM768",
        "SecureEnclave.MLKEM1024",
        "SecureEnclave.MLDSA65",
        "SecureEnclave.MLDSA87"
    ]

    for typeName in types {
        rows.append(Row(
            api: "CryptoKit",
            type: typeName,
            created: "no",
            error: reason,
            operation: "generate",
            supported: "no"
        ))
    }
}

#if compiler(>=6.2)
// CryptoKit docs: https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem768
@available(macOS 26.0, iOS 26.0, macCatalyst 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
func postQuantumProbes() -> [CryptoKitProbe] {
    [
        CryptoKitProbe(
            typeName: "SecureEnclave.MLKEM768",
            algorithm: "ML-KEM-768",
            operation: "encapsulate+decapsulate",
            mismatch: "shared secrets differ",
            makeKey: { accessControl in
                let key: SecureEnclave.MLKEM768.PrivateKey
                if let accessControl = accessControl {
                    key = try SecureEnclave.MLKEM768.PrivateKey(
                        accessControl: accessControl
                    )
                } else {
                    key = try SecureEnclave.MLKEM768.PrivateKey.generate()
                }
                return {
                    let result = try key.publicKey.encapsulate()
                    let recovered = try key.decapsulate(result.encapsulated)
                    let sharedData = result.sharedSecret.withUnsafeBytes { Data($0) }
                    let recoveredData = recovered.withUnsafeBytes { Data($0) }
                    return sharedData == recoveredData
                }
            }
        ),
        CryptoKitProbe(
            typeName: "SecureEnclave.MLKEM1024",
            algorithm: "ML-KEM-1024",
            operation: "encapsulate+decapsulate",
            mismatch: "shared secrets differ",
            makeKey: { accessControl in
                let key: SecureEnclave.MLKEM1024.PrivateKey
                if let accessControl = accessControl {
                    key = try SecureEnclave.MLKEM1024.PrivateKey(
                        accessControl: accessControl
                    )
                } else {
                    key = try SecureEnclave.MLKEM1024.PrivateKey.generate()
                }
                return {
                    let result = try key.publicKey.encapsulate()
                    let recovered = try key.decapsulate(result.encapsulated)
                    let sharedData = result.sharedSecret.withUnsafeBytes { Data($0) }
                    let recoveredData = recovered.withUnsafeBytes { Data($0) }
                    return sharedData == recoveredData
                }
            }
        ),
        CryptoKitProbe(
            typeName: "SecureEnclave.MLDSA65",
            algorithm: "ML-DSA-65",
            operation: "sign+verify",
            mismatch: "signature verification returned false",
            makeKey: { accessControl in
                let key: SecureEnclave.MLDSA65.PrivateKey
                if let accessControl = accessControl {
                    key = try SecureEnclave.MLDSA65.PrivateKey(
                        accessControl: accessControl
                    )
                } else {
                    key = try SecureEnclave.MLDSA65.PrivateKey()
                }
                return {
                    let message = Data(repeating: 0x42, count: 32)
                    let signature: Data = try key.signature(for: message)
                    return key.publicKey.isValidSignature(signature, for: message)
                }
            }
        ),
        CryptoKitProbe(
            typeName: "SecureEnclave.MLDSA87",
            algorithm: "ML-DSA-87",
            operation: "sign+verify",
            mismatch: "signature verification returned false",
            makeKey: { accessControl in
                let key: SecureEnclave.MLDSA87.PrivateKey
                if let accessControl = accessControl {
                    key = try SecureEnclave.MLDSA87.PrivateKey(
                        accessControl: accessControl
                    )
                } else {
                    key = try SecureEnclave.MLDSA87.PrivateKey()
                }
                return {
                    let message = Data(repeating: 0x42, count: 32)
                    let signature: Data = try key.signature(for: message)
                    return key.publicKey.isValidSignature(signature, for: message)
                }
            }
        )
    ]
}
#endif

func cryptoKitProbeRows(_ rows: inout [Row]) {
    if #available(macOS 10.15, iOS 13.0, *) {
        let available = SecureEnclave.isAvailable
        rows.append(Row(
            api: "CryptoKit",
            type: "SecureEnclave",
            operation: "isAvailable",
            supported: available ? "yes" : "no"
        ))

        if available == false {
            return
        }

        for probe in cryptoKitProbes() {
            probeCryptoKitType(&rows, probe)
        }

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
            for probe in postQuantumProbes() {
                probeCryptoKitType(&rows, probe)
            }
        } else {
            addPostQuantumUnavailableRows(&rows, reason: "OS older than 26.0")
        }
        #else
        addPostQuantumUnavailableRows(&rows, reason: "not compiled (compiler<6.2)")
        #endif
    } else {
        rows.append(Row(
            api: "CryptoKit",
            type: "SecureEnclave",
            created: "no",
            error: "OS older than macOS 10.15 / iOS 13.0",
            operation: "isAvailable",
            supported: "no"
        ))
    }
}
#endif
