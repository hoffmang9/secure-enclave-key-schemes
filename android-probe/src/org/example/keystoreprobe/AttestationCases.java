package org.example.keystoreprobe;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;

final class AttestationCases {
    private AttestationCases() {}

    static void attestKey(ProbeRunner r, boolean sb) {
        r.runKeyPair("EC-attest-key", "secp256r1/PURPOSE_ATTEST_KEY", sb, "ak", "EC",
            KeyProperties.PURPOSE_ATTEST_KEY,
            b -> b.setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge("attest-key-parent".getBytes(StandardCharsets.UTF_8)),
            (key, alias, row) -> {
                Certificate[] pchain = r.ks.getCertificateChain(alias);
                if (pchain == null || pchain.length == 0) {
                    throw new IllegalStateException("attest key has no certificate chain");
                }
                row.put("attestKeyChainLen", pchain.length);
                String la = r.alias("akleaf");
                byte[] ch = new byte[32];
                r.rnd.nextBytes(ch);
                KeyGenParameterSpec ls = new KeyGenParameterSpec.Builder(la, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(ch)
                    .setAttestKeyAlias(alias)
                    .setIsStrongBoxBacked(sb)
                    .build();
                r.genKP("EC", ls);
                Certificate[] lc = r.ks.getCertificateChain(la);
                if (lc == null || lc.length == 0) {
                    throw new IllegalStateException("leaf key has no certificate chain");
                }
                row.put("leafChainLen", lc.length);
                X509Certificate leaf = (X509Certificate) lc[0];
                X509Certificate parent = (X509Certificate) pchain[0];
                leaf.verify(parent.getPublicKey());
                row.put("leafSignedByAttestKey", true);
                row.put("leafIssuer", ProbeUtil.classifyName(leaf.getIssuerX500Principal()));
                row.put("keyDescription", KeyDescription.parse(
                    leaf.getExtensionValue(KeyDescription.OID), ch));
                return true;
            });
    }

    static void attestationCases(ProbeRunner r, boolean sb) {
        attestation(r, sb, false);
        attestation(r, sb, true);
    }

    private static void attestation(ProbeRunner r, final boolean sb, final boolean rsa) {
        final byte[] ch = new byte[32];
        r.rnd.nextBytes(ch);
        r.runKeyPair("Attestation", rsa ? "RSA-2048 attested" : "P-256 attested", sb,
            "att", rsa ? "RSA" : "EC",
            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY,
            b -> {
                b.setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(ch);
                if (rsa) {
                    b.setKeySize(2048)
                        .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1);
                } else {
                    b.setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"));
                }
            },
            (key, alias, row) -> {
                Certificate[] c = r.ks.getCertificateChain(alias);
                if (c == null || c.length == 0) {
                    throw new IllegalStateException("attestation key has no certificate chain");
                }
                row.put("chainLen", c.length);
                JSONArray certs = new JSONArray();
                boolean chainOk = true;
                boolean rootSelfSigned = false;
                for (int i = 0; i < c.length; i++) {
                    X509Certificate x = (X509Certificate) c[i];
                    JSONObject co = new JSONObject();
                    co.put("subject", ProbeUtil.classifyName(x.getSubjectX500Principal()));
                    co.put("issuer", ProbeUtil.classifyName(x.getIssuerX500Principal()));
                    co.put("selfIssued",
                        x.getSubjectX500Principal().equals(x.getIssuerX500Principal()));
                    co.put("sigAlg", x.getSigAlgName());
                    co.put("pubKey", ProbeUtil.pubDesc(x.getPublicKey()));
                    co.put("notBefore", ProbeUtil.dateUtc(x.getNotBefore().getTime()));
                    co.put("notAfter", ProbeUtil.dateUtc(x.getNotAfter().getTime()));
                    co.put("hasKeyDescExt",
                        x.getExtensionValue(KeyDescription.OID) != null);
                    co.put("hasProvisioningInfoExt",
                        x.getExtensionValue("1.3.6.1.4.1.11129.2.1.30") != null);
                    boolean verified;
                    try {
                        X509Certificate issuer =
                            (X509Certificate) c[Math.min(i + 1, c.length - 1)];
                        x.verify(issuer.getPublicKey());
                        co.put("sigVerifies", true);
                        verified = true;
                    } catch (Throwable t) {
                        co.put("sigVerifies", false);
                        co.put("verifyError", t.getClass().getName());
                        chainOk = false;
                        verified = false;
                    }
                    if (i == c.length - 1) {
                        rootSelfSigned = verified;
                    }
                    certs.put(co);
                }
                row.put("certs", certs);
                // This checks internal chain consistency only; it does not pin a root.
                row.put("chainSignaturesVerify", chainOk);

                X509Certificate root = (X509Certificate) c[c.length - 1];
                row.put("rootSelfSigned", rootSelfSigned);
                row.put("rootPubKeySha256", ProbeUtil.sha256Hex(root.getPublicKey().getEncoded()));

                X509Certificate leaf = (X509Certificate) c[0];
                row.put("keyDescription", KeyDescription.parse(
                    leaf.getExtensionValue(KeyDescription.OID), ch));

                return chainOk;
            });
    }
}
