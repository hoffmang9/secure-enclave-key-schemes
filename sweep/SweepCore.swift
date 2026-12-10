// SE completeness sweep. Ephemeral keys only: never sets kSecAttrIsPermanent,
// never writes the keychain, never prints key material.
import Foundation
import Security
import CryptoKit
import LocalAuthentication
import ObjectiveC

struct SweepOutput {
    let dir: URL
    init(dir: URL) {
        self.dir = dir
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            FileHandle.standardError.write(Data("sweep: cannot create \(dir.path): \(error)\n".utf8))
        }
    }
    func write(_ name: String, _ lines: [String]) {
        writeText(name, lines.joined(separator: "\n") + "\n")
    }
    func writeText(_ name: String, _ text: String) {
        do {
            try text.write(to: dir.appendingPathComponent(name), atomically: true, encoding: .utf8)
        } catch {
            FileHandle.standardError.write(Data("sweep: cannot write \(name): \(error)\n".utf8))
        }
    }
}
func resourceLines(_ name: String) -> [String] {
    guard let p = Bundle.main.path(forResource: name, ofType: "txt"), let s = try? String(contentsOfFile: p, encoding: .utf8) else { fatalError("sweep: missing bundled resource \(name).txt") }
    return s.split(separator: "\n").map(String.init)
}
// Intentionally differs from the probe's cleanedText: truncates to 140 characters, does not trim, and does not touch carriage returns, so the existing sweep output stays unchanged.
func clean(_ s: String) -> String {
    String(s.replacingOccurrences(of: "\n", with: " ").replacingOccurrences(of: "\t", with: " ").prefix(140))
}
func errStr(_ e: Unmanaged<CFError>?) -> String {
    guard let e = e?.takeRetainedValue() else { return "" }
    let ns = e as Error as NSError
    return clean("\(ns.domain):\(ns.code) \(CFErrorCopyDescription(e) as String? ?? "")")
}
nonisolated(unsafe) let RTLD_DEFAULT_ = UnsafeMutableRawPointer(bitPattern: -2)
func sym(_ name: String) -> CFTypeRef? {
    guard let p = dlsym(RTLD_DEFAULT_, name) else { return nil }
    return p.assumingMemoryBound(to: CFTypeRef?.self).pointee
}
func desc(_ v: CFTypeRef?) -> String {
    guard let v = v else { return "(null)" }
    if CFGetTypeID(v) == CFStringGetTypeID() { return "str:" + (v as! String) }
    if CFGetTypeID(v) == CFNumberGetTypeID() { return "num:" + "\(v as! NSNumber)" }
    return "other:" + clean(String(describing: v))
}
func acl(_ withUsage: Bool) -> SecAccessControl? {
    withUsage ? SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil) : nil
}
func makeKey(type: Any, size: Any?, usage: Bool) -> (SecKey?, String) {
    var priv: [String: Any] = [:]
    if let a = acl(usage) { priv[kSecAttrAccessControl as String] = a }
    var attrs: [String: Any] = [
        kSecAttrKeyType as String: type,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: priv,
    ]
    if let s = size { attrs[kSecAttrKeySizeInBits as String] = s }
    var e: Unmanaged<CFError>?
    let k = SecKeyCreateRandomKey(attrs as CFDictionary, &e)
    return (k, k == nil ? errStr(e) : "")
}
typealias EncapFn = @convention(c) (SecKey, CFString, UnsafeMutablePointer<Unmanaged<CFData>?>, UnsafeMutablePointer<Unmanaged<CFError>?>) -> Unmanaged<CFData>?
typealias DecapFn = @convention(c) (SecKey, CFString, CFData, UnsafeMutablePointer<Unmanaged<CFError>?>) -> Unmanaged<CFData>?
let encapFn = dlsym(RTLD_DEFAULT_, "SecKeyCreateEncapsulatedKey").map { unsafeBitCast($0, to: EncapFn.self) }
let decapFn = dlsym(RTLD_DEFAULT_, "SecKeyCreateDecapsulatedKey").map { unsafeBitCast($0, to: DecapFn.self) }

struct SweepConstants {
    var keyTypeConsts: [(String, String)]
    var sizeConsts: [(String, CFTypeRef)]
    var algConsts: [(String, SecKeyAlgorithm)]
}

func runConstants(_ out: SweepOutput) -> SweepConstants {
    // ---------- 1. constants ----------
    let names = resourceLines("const-names")
    var constLines = ["name\tvalue"]
    var keyTypeConsts: [(String, String)] = []
    var sizeConsts: [(String, CFTypeRef)] = []
    var algConsts: [(String, SecKeyAlgorithm)] = []
    for n in names {
        let v = sym(n)
        constLines.append("\(n)\t\(desc(v))")
        guard let v = v else { continue }
        if n.hasPrefix("kSecAttrKeyType"), CFGetTypeID(v) == CFStringGetTypeID() { keyTypeConsts.append((n, v as! String)) }
        if n.hasPrefix("kSecAttrKeySize") { sizeConsts.append((n, v)) }
        if n.hasPrefix("kSecKeyAlgorithm"), CFGetTypeID(v) == CFStringGetTypeID() { algConsts.append((n, SecKeyAlgorithm(rawValue: v as! CFString))) }
    }
    out.write("constants.tsv", constLines)
    return SweepConstants(keyTypeConsts: keyTypeConsts, sizeConsts: sizeConsts, algConsts: algConsts)
}

private let secOpEncapsulate = SecKeyOperationType(rawValue: 5)!  // SPI operation type, not in the public SDK
private let secOpDecapsulate = SecKeyOperationType(rawValue: 6)!  // SPI operation type, not in the public SDK

enum SweepOp: String, CaseIterable {
    case sign, verify, encrypt, decrypt, keyExchange, encapsulate, decapsulate
    var usesPrivateKey: Bool {
        switch self {
        case .sign, .decrypt, .keyExchange, .decapsulate: return true
        case .verify, .encrypt, .encapsulate: return false
        }
    }
    var secOperation: SecKeyOperationType {
        switch self {
        case .sign: return .sign
        case .verify: return .verify
        case .encrypt: return .encrypt
        case .decrypt: return .decrypt
        case .keyExchange: return .keyExchange
        case .encapsulate: return secOpEncapsulate
        case .decapsulate: return secOpDecapsulate
        }
    }
}

func runKeyTypeAndSizeSweep(_ out: SweepOutput, _ c: SweepConstants) {
    // ---------- 2. key-type sweep ----------
    var candidates: [(String, String)] = []  // (label, value)
    var seen = Set<String>()
    func addCand(_ l: String, _ v: String) { if !seen.contains(v) { seen.insert(v); candidates.append((l, v)) } }
    for (n, v) in c.keyTypeConsts { addCand(n, v) }
    for s in ["Ed25519","ed25519","X25519","x25519","Curve25519","curve25519","Ed448","X448","Curve448","secp256k1","secp256r1","secp384r1","secp521r1","prime256v1","P256","P-256","P384","P-384","P521","P-521","EC","ECDSA","ECDH","RSA","brainpoolP256r1","brainpoolP384r1","SM2","MLKEM","ML-KEM","MLKEM768","ML-KEM-768","MLKEM1024","MLDSA","ML-DSA","MLDSA65","ML-DSA-65","MLDSA87","Kyber","Kyber768","Dilithium","XWing","X-Wing","SLHDSA","SLH-DSA","HybridSig","PKA","pka","ecP256","ecP384","pkaP256","pkaP384","curve25519Wrap","kyber768","kyber1024","attestation","sym","AES"] { addCand("guess", s) }
    for i in 0...200 { addCand("num", String(i)) }
    for i in [1000, 1024, 2048] + Array(2147483640...2147483710) { addCand("num", String(i)) }

    var baseSizes: [(String, Any?)] = [("omit", nil)]
    for s in [0, 1, 128, 160, 192, 224, 255, 256, 320, 384, 448, 456, 512, 521, 768, 1024, 2048, 3072, 4096] { baseSizes.append((String(s), s)) }
    for (n, v) in c.sizeConsts where n != "kSecAttrKeySizeInBits" { baseSizes.append((n + "=" + desc(v), v)) }

    var lines = ["label\ttype_value\tsize\tacl\tcreated\terror"]
    var created: [(String, String, String, Any?)] = []
    var hist: [String: [String: Int]] = [:]
    for (l, v) in candidates {
        for (sl, s) in baseSizes {
            let (k, e) = makeKey(type: v, size: s, usage: true)
            lines.append("\(l)\t\(v)\t\(sl)\tprivateKeyUsage\t\(k != nil ? "yes" : "no")\t\(e)")
            if k != nil { created.append((l, v, sl, s)) }
            let outcome = k != nil ? "CREATED" : String(e.prefix(60))
            hist[v, default: [:]][outcome, default: 0] += 1
        }
    }
    out.write("keytype-sweep.tsv", lines)

    // error histogram per type
    var hl = ["type_value\toutcome\tcount"]
    for (k, v) in hist.sorted(by: { $0.key < $1.key }) { for (e, n) in v.sorted(by: { $0.key < $1.key }) { hl.append("\(k)\t\(e)\t\(n)") } }
    out.write("keytype-histogram.tsv", hl)

    // ---------- 3. size sweep: 1...1024, then a coarse list up to 8192 ----------
    let createdTypes = Array(Set(created.map { $0.1 })).sorted()
    var sl = ["type_value\tsize\tacl\tcreated\terror"]
    for t in createdTypes {
        for acl in [true, false] {
            for s in Array(1...1024) + [1056, 1088, 1152, 1280, 1536, 2048, 3072, 4096, 8192] {
                let (k, e) = makeKey(type: t, size: s, usage: acl)
                sl.append("\(t)\t\(s)\t\(acl ? "privateKeyUsage" : "none")\t\(k != nil ? "yes" : "no")\t\(k == nil ? e : "")")
            }
        }
    }
    out.write("size-sweep.tsv", sl)

    // ---------- 4. algorithm matrix for each distinct created (type,size) ----------
    var ml = ["type_value\tsize\talgorithm\top\tkey\tsupported\troundtrip"]
    var attrL = ["type_value\tsize\treturned_type\treturned_bits\ttoken\tpub_export_len\tpriv_export"]
    var doneTS = Set<String>()
    for (_, t, sLabel, s) in created {
        // collapse sizes that produce the same key: use returned attributes
        let (kOpt, _) = makeKey(type: t, size: s, usage: true)
        guard let k = kOpt, let pub = SecKeyCopyPublicKey(k) else { continue }
        let a = SecKeyCopyAttributes(k) as? [String: Any] ?? [:]
        let rt = "\(a[kSecAttrKeyType as String] ?? "")"; let rb = "\(a[kSecAttrKeySizeInBits as String] ?? "")"
        let tok = "\(a[kSecAttrTokenID as String] ?? "")"
        var e: Unmanaged<CFError>?
        let pe = SecKeyCopyExternalRepresentation(pub, &e) as Data?
        var e2: Unmanaged<CFError>?
        let privExp = SecKeyCopyExternalRepresentation(k, &e2) == nil ? "refused " + errStr(e2) : "EXPORTED(unexpected)"
        attrL.append("\(t)\t\(sLabel)\t\(rt)\t\(rb)\t\(tok)\t\(pe?.count ?? -1)\t\(clean(privExp))")
        let sig = "\(rt)|\(rb)"
        if doneTS.contains(sig) { continue }
        doneTS.insert(sig)
        let msg = Data("se-sweep test message".utf8)
        let dig = Data(SHA256.hash(data: msg))
        for (an, alg) in c.algConsts {
            for op in SweepOp.allCases {
                let key = op.usesPrivateKey ? k : pub
                let sup = SecKeyIsAlgorithmSupported(key, op.secOperation, alg)
                guard sup else { continue }
                var rtOK = ""
                var ee: Unmanaged<CFError>?
                switch op {
                case .sign:
                    let input = an.contains("Digest") || an.hasSuffix("RFC4754") || an.hasSuffix("X962") || an.hasSuffix("Raw") ? dig : msg
                    if let sg = SecKeyCreateSignature(k, alg, input as CFData, &ee) as Data? {
                        rtOK = SecKeyVerifySignature(pub, alg, input as CFData, sg as CFData, nil) ? "yes" : "verify-failed"
                    } else { rtOK = "no " + errStr(ee) }
                case .encrypt:
                    if let ct = SecKeyCreateEncryptedData(pub, alg, Data(repeating: 7, count: 16) as CFData, &ee) as Data? {
                        var e3: Unmanaged<CFError>?
                        let pt = SecKeyCreateDecryptedData(k, alg, ct as CFData, &e3) as Data?
                        if let pt = pt {
                            rtOK = pt == Data(repeating: 7, count: 16) ? "yes" : "mismatch"
                        } else {
                            rtOK = "decrypt-failed " + errStr(e3)
                        }
                    } else { rtOK = "no " + errStr(ee) }
                case .keyExchange:
                    // Same-type software peer isn't generic; use own public key (self-DH) to test the op.
                    let params = [SecKeyKeyExchangeParameter.requestedSize.rawValue: 32] as CFDictionary
                    rtOK = SecKeyCopyKeyExchangeResult(k, alg, pub, params, &ee) != nil ? "yes(self)" : "no " + errStr(ee)
                case .encapsulate:
                    if let enc = encapFn, let dec = decapFn {
                        var shared: Unmanaged<CFData>?
                        if let ek = enc(pub, alg.rawValue, &shared, &ee)?.takeRetainedValue() {
                            let sh = shared?.takeRetainedValue() as Data?
                            var e3: Unmanaged<CFError>?
                            let d2 = dec(k, alg.rawValue, ek, &e3)?.takeRetainedValue() as Data?
                            rtOK = (sh != nil && sh == d2) ? "yes" : "decap-failed " + errStr(e3)
                        } else { rtOK = "no " + errStr(ee) }
                    } else { rtOK = "spi-missing" }
                default: break
                }
                ml.append("\(rt)\t\(rb)\t\(an)\t\(op.rawValue)\t\(op.usesPrivateKey ? "private" : "public")\tyes\t\(clean(rtOK))")
            }
        }
        ml.append("\(rt)\t\(rb)\t(matrix)\t\(c.algConsts.count) algorithms x 7 ops checked\t\t\t")
    }
    out.write("created-attributes.tsv", attrL)
    out.write("algorithm-matrix.tsv", ml)
}

func runObjCScan(_ out: SweepOutput) {
    // ---------- 5. ObjC runtime: SE-related classes ----------
    var ol: [String] = []
    _ = dlopen("/System/Library/PrivateFrameworks/CryptoKitCBridging.framework/Versions/A/CryptoKitCBridging", RTLD_NOW)
    _ = dlopen("/System/Library/Frameworks/CryptoTokenKit.framework/Versions/A/CryptoTokenKit", RTLD_NOW)
    var count: UInt32 = 0
    if let all = objc_copyClassList(&count) {
        let cls = UnsafeBufferPointer(start: all, count: Int(count))
        for c in cls {
            let n = String(cString: class_getName(c))
            guard n.range(of: "SEP|SecureEnclave|Enclave|AKS|TKSE", options: .regularExpression) != nil, !n.hasPrefix("_TtC") || n.contains("Enclave") else { continue }
            ol.append("class \(n)")
            for meta in [false, true] {
                let target: AnyClass = meta ? object_getClass(c)! : c
                var mc: UInt32 = 0
                if let ms = class_copyMethodList(target, &mc) {
                    for i in 0..<Int(mc) { ol.append("  \(meta ? "+" : "-")\(NSStringFromSelector(method_getName(ms[i])))") }
                    free(ms)
                }
            }
        }
    }
    out.write("objc-classes.txt", ol)
}
// The three @_silgen_name declarations below call Swift initializers of
// CryptoKit types. Each shim writes its result indirectly into a
// caller-provided Big (256 bytes), which dhX25519/dhP384 read back with
// raw.load(as:); so each hidden type is resolved and size-checked before
// its shim is called.
struct Big { var a: (UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64,
                     UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64) = (0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0) }
let p384KAType = "9CryptoKit13SecureEnclaveO4P384O12KeyAgreementO07PrivateF0V"
@_silgen_name("$s9CryptoKit13SecureEnclaveO4P384O12KeyAgreementO07PrivateF0V20compactRepresentable13accessControl21authenticationContextAISb_So09SecAccessL3RefaSo9LAContextCSgtKcfC")
func _p384KAInit(_ c: Bool, _ ac: __owned SecAccessControl, _ ctx: __owned LAContext?) throws -> Big
let p384SigType = "9CryptoKit13SecureEnclaveO4P384O7SigningO10PrivateKeyV"
@_silgen_name("$s9CryptoKit13SecureEnclaveO4P384O7SigningO10PrivateKeyV20compactRepresentable13accessControl21authenticationContextAISb_So09SecAccessL3RefaSo9LAContextCSgtKcfC")
func _p384SigInit(_ c: Bool, _ ac: __owned SecAccessControl, _ ctx: __owned LAContext?) throws -> Big
let x25519KAType = "9CryptoKit13SecureEnclaveO10Curve25519O12KeyAgreementO07PrivateF0V"
@_silgen_name("$s9CryptoKit13SecureEnclaveO10Curve25519O12KeyAgreementO07PrivateF0V18dataRepresentation21authenticationContextAI10Foundation4DataV_So9LAContextCSgtKcfC")
func _x25519KAFromData(_ d: __owned Data, _ ctx: __owned LAContext?) throws -> Big

struct HiddenTypeSkipped: Error { let reason: String }
func layoutSize(of type: Any.Type) -> Int {
    func size<T>(_ t: T.Type) -> Int { MemoryLayout<T>.size }
    return _openExistential(type, do: size)
}
/// Resolves a hidden type by mangled name and checks that it fits the shim result buffer.
func hiddenType<T>(_ mangledName: String, as _: T.Type) throws -> T {
    guard let type = _typeByName(mangledName) else { throw HiddenTypeSkipped(reason: "skipped: type not found") }
    let size = layoutSize(of: type)
    guard size <= MemoryLayout<Big>.size else { throw HiddenTypeSkipped(reason: "skipped: size=\(size) exceeds \(MemoryLayout<Big>.size)") }
    guard let typed = type as? T else { throw HiddenTypeSkipped(reason: "skipped: not a key agreement type") }
    return typed
}

extension DiffieHellmanKeyAgreement {
    static func _x(_ raw: UnsafeRawPointer, _ sw: Curve25519.KeyAgreement.PrivateKey, _ praw: Data) throws -> String { try dhX25519(Self.self, raw, sw, praw) }
    static func _p(_ raw: UnsafeRawPointer, _ sw: P384.KeyAgreement.PrivateKey) throws -> String { try dhP384(Self.self, raw, sw) }
}
func dhX25519<T: DiffieHellmanKeyAgreement>(_ t: T.Type, _ raw: UnsafeRawPointer, _ sw: Curve25519.KeyAgreement.PrivateKey, _ praw: Data) throws -> String {
    let key = raw.load(as: T.self)
    guard let cpub = key.publicKey as Any as? Curve25519.KeyAgreement.PublicKey else { return "publicKey type \(type(of: key.publicKey))" }
    guard let swp = sw.publicKey as Any as? T.PublicKey else { return "cannot cast software pub" }
    let s1 = try key.sharedSecretFromKeyAgreement(with: swp)
    let s2 = try sw.sharedSecretFromKeyAgreement(with: cpub)
    return "pub_matches_SecKey=\(cpub.rawRepresentation == praw) shared_equal_with_software=\(s1.withUnsafeBytes{Data($0)} == s2.withUnsafeBytes{Data($0)})"
}
func dhP384<T: DiffieHellmanKeyAgreement>(_ t: T.Type, _ raw: UnsafeRawPointer, _ sw: P384.KeyAgreement.PrivateKey) throws -> String {
    let key = raw.load(as: T.self)
    guard let cpub = key.publicKey as Any as? P384.KeyAgreement.PublicKey else { return "publicKey type \(type(of: key.publicKey))" }
    guard let swp = sw.publicKey as Any as? T.PublicKey else { return "cannot cast software pub" }
    let s1 = try key.sharedSecretFromKeyAgreement(with: swp)
    let s2 = try sw.sharedSecretFromKeyAgreement(with: cpub)
    return "pub_len=\(cpub.x963Representation.count) shared_equal_with_software_P384=\(s1.withUnsafeBytes{Data($0)} == s2.withUnsafeBytes{Data($0)})"
}
// SPI attribute holding the Secure Enclave token object blob
let secKeyTokenObjectIDAttribute = "toid"
func runCrossChecks(_ out: SweepOutput) {
    var xl: [String] = []
    func rec(_ s: String) { xl.append(s); print(s) }
    let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil)!
    // Ed25519 SE (SecKey type 105) vs software verifier
    if case let (k?, _) = makeKey(type: "105", size: nil, usage: true), let pub = SecKeyCopyPublicKey(k), let praw = SecKeyCopyExternalRepresentation(pub, nil) as Data? {
        let msg = Data("cross-check".utf8)
        var e: Unmanaged<CFError>?
        let alg = SecKeyAlgorithm(rawValue: sym("kSecKeyAlgorithmEdDSASignatureMessageCurve25519SHA512") as! CFString)
        if let sig = SecKeyCreateSignature(k, alg, msg as CFData, &e) as Data?, let swPub = try? Curve25519.Signing.PublicKey(rawRepresentation: praw) {
            rec("Ed25519-SE\tsignature_len=\(sig.count)\tCryptoKit_software_verify=\(swPub.isValidSignature(sig, for: msg))")
        } else { rec("Ed25519-SE\tsign failed \(errStr(e))") }
    }
    // X25519 SE (106) vs software peer
    if case let (k?, _) = makeKey(type: "106", size: nil, usage: true), let pub = SecKeyCopyPublicKey(k), let praw = SecKeyCopyExternalRepresentation(pub, nil) as Data? {
        let sw = Curve25519.KeyAgreement.PrivateKey()
        var e: Unmanaged<CFError>?
        let peerAttrs: [String: Any] = [kSecAttrKeyType as String: "106", kSecAttrKeyClass as String: kSecAttrKeyClassPublic]
        if let peer = SecKeyCreateWithData(sw.publicKey.rawRepresentation as CFData, peerAttrs as CFDictionary, &e),
           let seShared = SecKeyCopyKeyExchangeResult(k, .ecdhKeyExchangeStandard, peer, [:] as CFDictionary, &e) as Data?,
           let swShared = try? sw.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: praw)) {
            let swBytes = swShared.withUnsafeBytes { Data($0) }
            rec("X25519-SE\tSE_x_softwarePeer == software_x_SEpub: \(seShared == swBytes) (len \(seShared.count))")
        } else { rec("X25519-SE\tfailed \(errStr(e))") }
        // hidden CryptoKit SecureEnclave.Curve25519.KeyAgreement from the SecKey's token blob
        let attrs = SecKeyCopyAttributes(k) as? [String: Any] ?? [:]
        if let blob = attrs[secKeyTokenObjectIDAttribute] as? Data {
            do {
                let t = try hiddenType(x25519KAType, as: (any DiffieHellmanKeyAgreement.Type).self)
                var b = try _x25519KAFromData(blob, nil)
                let r = try withUnsafeBytes(of: &b) { p in try t._x(p.baseAddress!, sw, praw) }
                rec("CryptoKit(hidden) SecureEnclave.Curve25519.KeyAgreement init(dataRepresentation: SecKey toid)\tsize=\(layoutSize(of: t))\t\(r)")
            } catch let skip as HiddenTypeSkipped {
                rec("CryptoKit(hidden) SecureEnclave.Curve25519.KeyAgreement\t\(skip.reason)")
            } catch {
                rec("CryptoKit(hidden) SecureEnclave.Curve25519.KeyAgreement init(dataRepresentation:)\tthrew \(clean(String(describing: error)))")
            }
        } else { rec("X25519-SE\tno toid attribute; keys: \(attrs.keys.sorted())") }
    }
    // ML-KEM SE (110) vs software encapsulation; ML-DSA SE (111) vs software verify
    let kemCases: [(sz: String, label: String, encapsulate: (Data) throws -> (shared: Data, ct: Data))] = [
        ("768", "MLKEM768", { praw in
            let r = try MLKEM768.PublicKey(rawRepresentation: praw).encapsulate()
            return (r.sharedSecret.withUnsafeBytes { Data($0) }, r.encapsulated)
        }),
        ("1024", "MLKEM1024", { praw in
            let r = try MLKEM1024.PublicKey(rawRepresentation: praw).encapsulate()
            return (r.sharedSecret.withUnsafeBytes { Data($0) }, r.encapsulated)
        }),
    ]
    if let dec = decapFn {
        for (sz, label, encapsulate) in kemCases {
            if case let (k?, _) = makeKey(type: "110", size: sz, usage: true), let pub = SecKeyCopyPublicKey(k), let praw = SecKeyCopyExternalRepresentation(pub, nil) as Data? {
                do {
                    let (shared, ct) = try encapsulate(praw)
                    var e: Unmanaged<CFError>?
                    let alg = sym("kSecKeyAlgorithmKEMMLKEM") as! CFString
                    let d = dec(k, alg, ct as CFData, &e)?.takeRetainedValue() as Data?
                    rec("\(label)-SecKey-SE\tsoftware_encapsulate -> SE_decapsulate equal: \(d == shared) \(d == nil ? errStr(e) : "")")
                } catch { rec("\(label)-SecKey-SE\tsoftware side threw \(error)") }
            }
        }
    } else {
        for (_, label, _) in kemCases { rec("\(label)-SecKey-SE\tspi-missing") }
    }
    let mldsaCases: [(sz: String, label: String, verify: (Data, Data, Data) -> Bool)] = [
        ("65", "MLDSA65", { praw, sig, msg in (try? MLDSA65.PublicKey(rawRepresentation: praw).isValidSignature(sig, for: msg)) ?? false }),
        ("87", "MLDSA87", { praw, sig, msg in (try? MLDSA87.PublicKey(rawRepresentation: praw).isValidSignature(sig, for: msg)) ?? false }),
    ]
    for (sz, label, verify) in mldsaCases {
        if case let (k?, _) = makeKey(type: "111", size: sz, usage: true), let pub = SecKeyCopyPublicKey(k), let praw = SecKeyCopyExternalRepresentation(pub, nil) as Data? {
            let msg = Data("cross-check".utf8)
            var e: Unmanaged<CFError>?
            let alg = SecKeyAlgorithm(rawValue: sym("kSecKeyAlgorithmMLDSASignatureMessage") as! CFString)
            if let sig = SecKeyCreateSignature(k, alg, msg as CFData, &e) as Data? {
                let ok = verify(praw, sig, msg)
                rec("\(label)-SecKey-SE\tsig_len=\(sig.count) CryptoKit_software_verify=\(ok)")
            } else { rec("\(label)-SecKey-SE\tsign failed \(errStr(e))") }
        }
    }
    // PKA P-256 (2147483678) vs software ECDSA verify
    let ecdsaCases: [(sz: Int, alg: SecKeyAlgorithm, verify: (Data, Data, Data) -> Bool)] = [
        (256, .ecdsaSignatureMessageX962SHA256, { praw, sig, msg in
            (try? P256.Signing.PublicKey(x963Representation: praw).isValidSignature(P256.Signing.ECDSASignature(derRepresentation: sig), for: msg)) ?? false
        }),
        (384, .ecdsaSignatureMessageX962SHA384, { praw, sig, msg in
            (try? P384.Signing.PublicKey(x963Representation: praw).isValidSignature(P384.Signing.ECDSASignature(derRepresentation: sig), for: msg)) ?? false
        }),
    ]
    for (sz, alg, verify) in ecdsaCases {
        if case let (k?, _) = makeKey(type: "2147483678", size: sz, usage: true), let pub = SecKeyCopyPublicKey(k), let praw = SecKeyCopyExternalRepresentation(pub, nil) as Data? {
            let msg = Data("cross-check".utf8)
            var e: Unmanaged<CFError>?
            if let sig = SecKeyCreateSignature(k, alg, msg as CFData, &e) as Data? {
                let ok = verify(praw, sig, msg)
                rec("ECSECPrimeRandomPKA-\(sz)-SE\tCryptoKit_software_verify=\(ok)")
            } else { rec("ECSECPrimeRandomPKA-\(sz)-SE\tsign failed \(errStr(e))") }
        }
    }
    // hidden CryptoKit SecureEnclave.P384
    do {
        let t = try hiddenType(p384KAType, as: (any DiffieHellmanKeyAgreement.Type).self)
        var b = try _p384KAInit(true, ac, nil)
        let sw = P384.KeyAgreement.PrivateKey()
        let r = try withUnsafeBytes(of: &b) { p in try t._p(p.baseAddress!, sw) }
        rec("CryptoKit(hidden) SecureEnclave.P384.KeyAgreement init(compactRepresentable:accessControl:)\tsize=\(layoutSize(of: t))\t\(r)")
    } catch let skip as HiddenTypeSkipped {
        rec("CryptoKit(hidden) SecureEnclave.P384.KeyAgreement\t\(skip.reason)")
    } catch {
        rec("CryptoKit(hidden) SecureEnclave.P384.KeyAgreement\tthrew \(clean(String(describing: error)))")
    }
    do {
        _ = try hiddenType(p384SigType, as: Any.Type.self)
        _ = try _p384SigInit(true, ac, nil)
        rec("CryptoKit(hidden) SecureEnclave.P384.Signing init(compactRepresentable:accessControl:)\tcreated (signing not exercised: no public protocol to call through)")
    } catch let skip as HiddenTypeSkipped {
        rec("CryptoKit(hidden) SecureEnclave.P384.Signing\t\(skip.reason)")
    } catch {
        rec("CryptoKit(hidden) SecureEnclave.P384.Signing\tthrew \(clean(String(describing: error)))")
    }
    out.write("cross-checks.txt", xl)
}

// ---------- symbol presence on this device (dlsym) ----------
func runSymbolCheck(_ out: SweepOutput) {
    _ = dlopen("/System/Library/PrivateFrameworks/AppleKeyStore.framework/AppleKeyStore", RTLD_NOW)
    _ = dlopen("/System/Library/PrivateFrameworks/CryptoKitPrivate.framework/CryptoKitPrivate", RTLD_NOW)
    _ = dlopen("/System/Library/Frameworks/CryptoTokenKit.framework/CryptoTokenKit", RTLD_NOW)
    var lines = ["list\tfound\tmissing"]
    var detail = ["list\tsymbol\tpresent"]
    for (list, res) in [("AppleKeyStore", "ex-AppleKeyStore"), ("CryptoKit", "ex-CryptoKit"), ("Security", "ex-Security"), ("CryptoTokenKit", "ex-CryptoTokenKit"), ("CryptoKitPrivate", "ex-CryptoKitPrivate")] {
        var f = 0, m = 0
        for s in resourceLines(res) {
            let n = s.hasPrefix("_") ? String(s.dropFirst()) : s
            let ok = dlsym(RTLD_DEFAULT_, n) != nil
            if ok { f += 1 } else { m += 1 }
            detail.append("\(list)\t\(s)\t\(ok ? "yes" : "no")")
        }
        lines.append("\(list)\t\(f)\t\(m)")
    }
    out.write("symbols-summary.tsv", lines)
    out.write("symbols-detail.tsv", detail)
}
