package org.example.keystoreprobe;

import android.security.keystore.KeyProperties;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

final class RsaCases {
    private RsaCases() {}

    static void rsaCases(ProbeRunner r, boolean sb) {
        for (int bits : new int[]{2048, 3072, 4096}) {
            rsaSign(r, sb, bits, "PKCS1");
            rsaSign(r, sb, bits, "PSS");
            rsaEnc(r, sb, bits, "OAEP");
            rsaEnc(r, sb, bits, "PKCS1");
            rsaWrapGen(r, sb, bits);
        }
    }

    private static void rsaSign(ProbeRunner r, boolean sb, final int bits, final String pad) {
        final boolean pss = pad.equals("PSS");
        r.runKeyPair("RSA-sign", "RSA-" + bits + "/" + pad + "/SHA-256", sb, "rs", "RSA",
            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY,
            b -> b.setKeySize(bits)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setSignaturePaddings(pss
                    ? KeyProperties.SIGNATURE_PADDING_RSA_PSS
                    : KeyProperties.SIGNATURE_PADDING_RSA_PKCS1),
            (kp, alias, row) -> {
                row.put("pub", ProbeUtil.pubDesc(kp.getPublic()));
                String sa = pss ? "SHA256withRSA/PSS" : "SHA256withRSA";
                byte[] msg = new byte[64];
                r.rnd.nextBytes(msg);
                Signature s = Signature.getInstance(sa);
                s.initSign(kp.getPrivate());
                s.update(msg);
                byte[] sig = s.sign();
                PublicKey sw = KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));
                Signature v = Signature.getInstance(sa);
                v.initVerify(sw);
                if (pss) {
                    try {
                        v.setParameter(new PSSParameterSpec(
                            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                    } catch (Throwable ignore) {}
                }
                v.update(msg);
                boolean ok = v.verify(sig);
                row.put("verifyProvider", v.getProvider().getName());
                return ok;
            });
    }

    private static void rsaEnc(ProbeRunner r, boolean sb, final int bits, final String pad) {
        final boolean oaep = pad.equals("OAEP");
        r.runKeyPair("RSA-encrypt",
            "RSA-" + bits + "/" + (oaep ? "OAEP-SHA256(MGF1-SHA1)" : "PKCS1v1.5"),
            sb, "re", "RSA",
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT,
            b -> b.setKeySize(bits)
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
                .setEncryptionPaddings(oaep
                    ? KeyProperties.ENCRYPTION_PADDING_RSA_OAEP
                    : KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1),
            (kp, alias, row) -> {
                byte[] pt = new byte[32];
                r.rnd.nextBytes(pt);
                PublicKey sw = KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));
                byte[] ctext;
                byte[] dec;
                if (oaep) {
                    OAEPParameterSpec ps = new OAEPParameterSpec(
                        "SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
                    Cipher e = Cipher.getInstance("RSA/ECB/OAEPPadding");
                    e.init(Cipher.ENCRYPT_MODE, sw, ps);
                    ctext = e.doFinal(pt);
                    Cipher d = Cipher.getInstance("RSA/ECB/OAEPPadding");
                    d.init(Cipher.DECRYPT_MODE, kp.getPrivate(), ps);
                    dec = d.doFinal(ctext);
                    row.put("decryptProvider", d.getProvider().getName());
                } else {
                    Cipher e = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                    e.init(Cipher.ENCRYPT_MODE, sw);
                    ctext = e.doFinal(pt);
                    Cipher d = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                    d.init(Cipher.DECRYPT_MODE, kp.getPrivate());
                    dec = d.doFinal(ctext);
                    row.put("decryptProvider", d.getProvider().getName());
                }
                return Arrays.equals(pt, dec);
            });
    }

    private static void rsaWrapGen(ProbeRunner r, boolean sb, final int bits) {
        r.runKeyPair("RSA-wrap", "RSA-" + bits + "/PURPOSE_WRAP_KEY(gen only)", sb, "rw", "RSA",
            KeyProperties.PURPOSE_WRAP_KEY,
            b -> b.setKeySize(bits)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setBlockModes(KeyProperties.BLOCK_MODE_ECB),
            null);
    }
}
