package org.example.keystoreprobe;

import android.security.keystore.KeyProperties;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

final class SymmetricCases {
    private SymmetricCases() {}

    static void symmetricCases(ProbeRunner r, boolean sb) {
        for (int bits : new int[]{128, 192, 256}) {
            for (String mode : new String[]{"GCM", "CBC", "CTR"}) {
                aes(r, sb, bits, mode);
            }
        }
        for (String h : new String[]{"HmacSHA256", "HmacSHA384", "HmacSHA512"}) {
            hmac(r, sb, h);
        }
    }

    private static void aes(ProbeRunner r, boolean sb, final int bits, final String mode) {
        final boolean gcm = mode.equals("GCM");
        final boolean cbc = mode.equals("CBC");
        final String pad = cbc
            ? KeyProperties.ENCRYPTION_PADDING_PKCS7
            : KeyProperties.ENCRYPTION_PADDING_NONE;
        final String transform = "AES/" + mode + "/" + (cbc ? "PKCS7Padding" : "NoPadding");
        r.runSecretKey("AES", "AES-" + bits + "/" + transform, sb, "aes", "AES",
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT,
            b -> b.setKeySize(bits)
                .setBlockModes(mode)
                .setEncryptionPaddings(pad),
            (k, alias, row) -> {
                byte[] pt = new byte[cbc ? 45 : 48];
                r.rnd.nextBytes(pt);
                Cipher e = Cipher.getInstance(transform);
                e.init(Cipher.ENCRYPT_MODE, k);
                byte[] aad = "kp-aad".getBytes(StandardCharsets.UTF_8);
                if (gcm) {
                    e.updateAAD(aad);
                }
                byte[] ct = e.doFinal(pt);
                byte[] iv = e.getIV();
                Cipher d = Cipher.getInstance(transform);
                if (gcm) {
                    d.init(Cipher.DECRYPT_MODE, k, new GCMParameterSpec(128, iv));
                    d.updateAAD(aad);
                } else {
                    d.init(Cipher.DECRYPT_MODE, k, new IvParameterSpec(iv));
                }
                byte[] dec = d.doFinal(ct);
                boolean ok = Arrays.equals(pt, dec);
                row.put("ivLen", iv.length);
                row.put("provider", e.getProvider().getName());
                if (gcm) {
                    ct[0] ^= 1;
                    try {
                        Cipher d2 = Cipher.getInstance(transform);
                        d2.init(Cipher.DECRYPT_MODE, k, new GCMParameterSpec(128, iv));
                        d2.updateAAD(aad);
                        d2.doFinal(ct);
                        row.put("tamperRejected", false);
                    } catch (AEADBadTagException bt) {
                        row.put("tamperRejected", true);
                    } catch (Throwable t2) {
                        row.put("tamperRejected", true);
                        row.put("tamperError", t2.getClass().getName());
                    }
                }
                try {
                    Cipher e2 = Cipher.getInstance(transform);
                    if (gcm) {
                        e2.init(Cipher.ENCRYPT_MODE, k, new GCMParameterSpec(128, new byte[12]));
                    } else {
                        e2.init(Cipher.ENCRYPT_MODE, k, new IvParameterSpec(new byte[16]));
                    }
                    row.put("callerIvRejected", false);
                } catch (Throwable t3) {
                    row.put("callerIvRejected", true);
                }
                return ok;
            });
    }

    private static void hmac(ProbeRunner r, boolean sb, final String alg) {
        r.runSecretKey("HMAC", alg, sb, "hm", alg,
            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY,
            b -> {},
            (k, alias, row) -> {
                byte[] msg = new byte[77];
                r.rnd.nextBytes(msg);
                Mac m1 = Mac.getInstance(alg);
                m1.init(k);
                byte[] t1 = m1.doFinal(msg);
                Mac m2 = Mac.getInstance(alg);
                m2.init(k);
                byte[] t2 = m2.doFinal(msg);
                msg[0] ^= 1;
                Mac m3 = Mac.getInstance(alg);
                m3.init(k);
                byte[] t3 = m3.doFinal(msg);
                boolean ok = Arrays.equals(t1, t2) && !Arrays.equals(t1, t3);
                row.put("macLen", t1.length);
                row.put("provider", m1.getProvider().getName());
                return ok;
            });
    }

    static void desede(ProbeRunner r, boolean sb) {
        r.runSecretKey("3DES", "DESede-168/CBC/PKCS7Padding", sb, "des", "DESede",
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT,
            b -> b.setKeySize(168)
                .setBlockModes(KeyProperties.BLOCK_MODE_CBC)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7),
            (k, alias, row) -> {
                byte[] pt = new byte[21];
                r.rnd.nextBytes(pt);
                Cipher e = Cipher.getInstance("DESede/CBC/PKCS7Padding");
                e.init(Cipher.ENCRYPT_MODE, k);
                byte[] ct = e.doFinal(pt);
                Cipher d = Cipher.getInstance("DESede/CBC/PKCS7Padding");
                d.init(Cipher.DECRYPT_MODE, k, new IvParameterSpec(e.getIV()));
                byte[] dec = d.doFinal(ct);
                return Arrays.equals(pt, dec);
            });
    }
}
