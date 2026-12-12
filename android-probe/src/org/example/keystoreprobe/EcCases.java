package org.example.keystoreprobe;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.KeyAgreement;

final class EcCases {
    private EcCases() {}

    static void ecCases(ProbeRunner r, boolean sb) {
        for (String c : new String[]{"secp256r1", "secp384r1", "secp521r1", "secp256k1"}) {
            for (String d : new String[]{
                    KeyProperties.DIGEST_SHA256,
                    KeyProperties.DIGEST_SHA384,
                    KeyProperties.DIGEST_SHA512,
                    KeyProperties.DIGEST_NONE}) {
                ecSign(r, sb, c, d);
            }
            ecdh(r, sb, c);
        }
    }

    private static void ecSign(ProbeRunner r, boolean sb, final String curve, final String digest) {
        final String sigAlg = sigAlgFor(digest);
        r.runKeyPair("EC-sign", curve + "/" + digest, sb, "ecs", "EC",
            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY,
            b -> b.setAlgorithmParameterSpec(new ECGenParameterSpec(curve))
                .setDigests(digest),
            (kp, alias, row) -> {
                row.put("pub", ProbeUtil.pubDesc(kp.getPublic()));
                row.put("sigAlg", sigAlg);
                byte[] msg = new byte[64];
                r.rnd.nextBytes(msg);
                if (sigAlg.startsWith("NONE")) {
                    msg = MessageDigest.getInstance("SHA-256").digest(msg);
                }
                Signature s = Signature.getInstance(sigAlg);
                s.initSign(kp.getPrivate());
                s.update(msg);
                byte[] sig = s.sign();
                row.put("signProvider", s.getProvider().getName());
                PublicKey swPub = KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));
                Signature v = Signature.getInstance(sigAlg);
                v.initVerify(swPub);
                v.update(msg);
                boolean ok = v.verify(sig);
                row.put("verifyProvider", v.getProvider().getName());
                msg[0] ^= 1;
                Signature v2 = Signature.getInstance(sigAlg);
                v2.initVerify(swPub);
                v2.update(msg);
                row.put("tamperRejected", !v2.verify(sig));
                row.put("sigLen", sig.length);
                return ok;
            });
    }

    private static void ecdh(ProbeRunner r, boolean sb, final String curve) {
        r.runKeyPair("EC-agree", curve + "/ECDH", sb, "ecdh", "EC",
            KeyProperties.PURPOSE_AGREE_KEY,
            b -> b.setAlgorithmParameterSpec(new ECGenParameterSpec(curve)),
            (kp, alias, row) -> {
                KeyPair peer;
                String peerSrc;
                boolean softwarePeer;
                try {
                    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                    g.initialize(new ECGenParameterSpec(curve));
                    peer = g.generateKeyPair();
                    peerSrc = "software:" + g.getProvider().getName();
                    softwarePeer = true;
                } catch (Throwable t) {
                    row.put("softwarePeerError", ProbeUtil.exc(t));
                    String pa = r.alias("ecdhpeer");
                    KeyGenParameterSpec ps = new KeyGenParameterSpec.Builder(
                            pa, KeyProperties.PURPOSE_AGREE_KEY)
                        .setAlgorithmParameterSpec(new ECGenParameterSpec(curve))
                        .build();
                    peer = r.genKP("EC", ps);
                    peerSrc = "AndroidKeyStore-TEE";
                    softwarePeer = false;
                }
                row.put("peerSource", peerSrc);
                KeyAgreement ka = KeyAgreement.getInstance("ECDH", "AndroidKeyStore");
                ka.init(kp.getPrivate());
                ka.doPhase(peer.getPublic(), true);
                byte[] s1 = ka.generateSecret();
                KeyAgreement kb = softwarePeer
                    ? KeyAgreement.getInstance("ECDH")
                    : KeyAgreement.getInstance("ECDH", "AndroidKeyStore");
                kb.init(peer.getPrivate());
                PublicKey myPub = kp.getPublic();
                if (softwarePeer) {
                    myPub = KeyFactory.getInstance("EC")
                        .generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));
                }
                kb.doPhase(myPub, true);
                byte[] s2 = kb.generateSecret();
                row.put("secretLen", s1.length);
                return Arrays.equals(s1, s2);
            });
    }

    static void ed25519(ProbeRunner r, boolean sb) {
        Variant[] variants = new Variant[]{
            new Variant("EC", new ECGenParameterSpec("ed25519"),
                "EC+ECGenParameterSpec(ed25519)"),
            new Variant("EC", NamedParameterSpec.ED25519,
                "EC+NamedParameterSpec.ED25519"),
            new Variant("EdDSA", NamedParameterSpec.ED25519,
                "EdDSA+NamedParameterSpec.ED25519"),
            new Variant("Ed25519", NamedParameterSpec.ED25519,
                "Ed25519+NamedParameterSpec.ED25519")
        };
        for (final Variant v : variants) {
            r.runKeyPair("Ed25519-sign", v.label, sb, "ed", v.kpgAlg,
                KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY,
                b -> b.setAlgorithmParameterSpec(v.spec)
                    .setDigests(KeyProperties.DIGEST_NONE),
                (kp, alias, row) -> {
                    row.put("pub", ProbeUtil.pubDesc(kp.getPublic()));
                    byte[] msg = new byte[100];
                    r.rnd.nextBytes(msg);
                    Signature s = null;
                    Throwable last = null;
                    for (String n : new String[]{"Ed25519", "EdDSA"}) {
                        try {
                            s = Signature.getInstance(n);
                            s.initSign(kp.getPrivate());
                            break;
                        } catch (Throwable t) {
                            last = t;
                            s = null;
                        }
                    }
                    if (s == null) {
                        if (last instanceof Exception) {
                            throw (Exception) last;
                        }
                        throw new IllegalStateException(last);
                    }
                    s.update(msg);
                    byte[] sig = s.sign();
                    row.put("signAlg", s.getAlgorithm());
                    row.put("signProvider", s.getProvider().getName());
                    row.put("sigLen", sig.length);
                    boolean ok = false;
                    String vinfo = "";
                    for (String n : new String[]{"Ed25519", "EdDSA"}) {
                        try {
                            PublicKey pub = kp.getPublic();
                            try {
                                pub = KeyFactory.getInstance(n)
                                    .generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));
                            } catch (Throwable ignore) {}
                            Signature vv = Signature.getInstance(n);
                            vv.initVerify(pub);
                            vv.update(msg);
                            ok = vv.verify(sig);
                            vinfo = n + "@" + vv.getProvider().getName();
                            break;
                        } catch (Throwable t) {
                            vinfo += n + ":" + t + "; ";
                        }
                    }
                    row.put("verifyVia", vinfo);
                    return ok;
                });
        }
    }

    static void x25519(ProbeRunner r, boolean sb) {
        Variant[] variants = new Variant[]{
            new Variant("EC", new ECGenParameterSpec("x25519"),
                "EC+ECGenParameterSpec(x25519)"),
            new Variant("XDH", NamedParameterSpec.X25519,
                "XDH+NamedParameterSpec.X25519"),
            new Variant("XDH", new ECGenParameterSpec("x25519"),
                "XDH+ECGenParameterSpec(x25519)"),
            new Variant("X25519", NamedParameterSpec.X25519,
                "X25519+NamedParameterSpec.X25519")
        };
        for (final Variant v : variants) {
            r.runKeyPair("X25519-agree", v.label, sb, "x", v.kpgAlg,
                KeyProperties.PURPOSE_AGREE_KEY,
                b -> b.setAlgorithmParameterSpec(v.spec),
                (kp, alias, row) -> {
                    row.put("pub", ProbeUtil.pubDesc(kp.getPublic()));
                    KeyPair peer = null;
                    String peerInfo = "";
                    for (String n : new String[]{"XDH", "X25519"}) {
                        try {
                            KeyPairGenerator g = KeyPairGenerator.getInstance(n);
                            try {
                                g.initialize(NamedParameterSpec.X25519);
                            } catch (Throwable ignore) {}
                            peer = g.generateKeyPair();
                            peerInfo = n + "@" + g.getProvider().getName();
                            break;
                        } catch (Throwable t) {
                            peerInfo += n + ":" + t + "; ";
                        }
                    }
                    row.put("peer", peerInfo);
                    if (peer == null) {
                        throw new IllegalStateException("no XDH peer key pair");
                    }
                    KeyAgreement ka = KeyAgreement.getInstance("XDH", "AndroidKeyStore");
                    ka.init(kp.getPrivate());
                    ka.doPhase(peer.getPublic(), true);
                    byte[] s1 = ka.generateSecret();
                    byte[] s2 = null;
                    String swInfo = "";
                    for (String n : new String[]{"XDH", "X25519"}) {
                        try {
                            KeyAgreement kb = KeyAgreement.getInstance(n);
                            kb.init(peer.getPrivate());
                            PublicKey myPub = kp.getPublic();
                            try {
                                myPub = KeyFactory.getInstance(n)
                                    .generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));
                            } catch (Throwable ignore) {}
                            kb.doPhase(myPub, true);
                            s2 = kb.generateSecret();
                            swInfo = n + "@" + kb.getProvider().getName();
                            break;
                        } catch (Throwable t) {
                            swInfo += n + ":" + t + "; ";
                        }
                    }
                    row.put("softwareSide", swInfo);
                    row.put("secretLen", s1.length);
                    return s2 != null && Arrays.equals(s1, s2);
                });
        }
    }

    private static String sigAlgFor(String digest) {
        switch (digest) {
            case "SHA-256": return "SHA256withECDSA";
            case "SHA-384": return "SHA384withECDSA";
            case "SHA-512": return "SHA512withECDSA";
            default: return "NONEwithECDSA";
        }
    }

    private static final class Variant {
        final String kpgAlg;
        final AlgorithmParameterSpec spec;
        final String label;

        Variant(String kpgAlg, AlgorithmParameterSpec spec, String label) {
            this.kpgAlg = kpgAlg;
            this.spec = spec;
            this.label = label;
        }
    }
}
