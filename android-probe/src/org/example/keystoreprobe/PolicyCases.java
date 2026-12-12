package org.example.keystoreprobe;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.json.JSONArray;
import org.json.JSONObject;

import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.function.Consumer;

final class PolicyCases {
    private PolicyCases() {}

    static void policyCases(ProbeRunner r, boolean sb) {
        policy(r, sb, "baseline(no policy)", b -> {}, 1, false);
        policy(r, sb, "unlockedDeviceRequired",
            b -> {
                b.setUnlockedDeviceRequired(true);
            }, 1, false);
        policy(r, sb, "maxUsageCount(1)",
            b -> {
                b.setMaxUsageCount(1);
            }, 2, true);
        policy(r, sb, "userAuth BIOMETRIC_STRONG per-op(timeout 0)",
            b -> {
                b.setUserAuthenticationRequired(true);
                b.setUserAuthenticationParameters(
                    0, KeyProperties.AUTH_BIOMETRIC_STRONG);
            }, 1, false);
        policy(r, sb, "userAuth DEVICE_CREDENTIAL per-op(timeout 0)",
            b -> {
                b.setUserAuthenticationRequired(true);
                b.setUserAuthenticationParameters(
                    0, KeyProperties.AUTH_DEVICE_CREDENTIAL);
            }, 1, false);
        policy(r, sb, "userAuth BIOMETRIC_STRONG|DEVICE_CREDENTIAL timeout 300s",
            b -> {
                b.setUserAuthenticationRequired(true);
                b.setUserAuthenticationParameters(
                    300,
                    KeyProperties.AUTH_BIOMETRIC_STRONG
                        | KeyProperties.AUTH_DEVICE_CREDENTIAL);
            }, 1, false);
        policy(r, sb, "userAuth BIOMETRIC_STRONG + invalidatedByBiometricEnrollment",
            b -> {
                b.setUserAuthenticationRequired(true);
                b.setUserAuthenticationParameters(
                    0, KeyProperties.AUTH_BIOMETRIC_STRONG);
                b.setInvalidatedByBiometricEnrollment(true);
            }, 1, false);
        policy(r, sb, "userConfirmationRequired",
            b -> {
                b.setUserConfirmationRequired(true);
            }, 1, false);
        policy(r, sb, "userPresenceRequired",
            b -> {
                b.setUserPresenceRequired(true);
            }, 1, false);
    }

    private static void p256(KeyGenParameterSpec.Builder b) {
        b.setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256);
    }

    private static void policy(ProbeRunner r, boolean sb, String name,
            Consumer<KeyGenParameterSpec.Builder> cfg, int signAttempts, boolean recheckKeyInfo) {
        r.runKeyPair("Policy", name, sb, "pol", "EC",
            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY,
            b -> {
                p256(b);
                cfg.accept(b);
            },
            (key, alias, row) -> {
                PrivateKey k = key.getPrivate();
                JSONArray att = new JSONArray();
                for (int i = 0; i < signAttempts; i++) {
                    att.put(trySign(k));
                }
                row.put("signAttempts", att);
                if (recheckKeyInfo) {
                    row.put("keyInfoAfter", r.keyInfo(k));
                    row.put("keyInfoAfterNote",
                        "read from the in-memory key handle after use; may be stale once the key is invalidated");
                }
                try {
                    row.put("aliasStillPresent", r.ks.containsAlias(alias));
                } catch (Throwable ignore) {}
                return true;
            });
    }

    private static JSONObject trySign(PrivateKey k) {
        JSONObject o = new JSONObject();
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            try {
                s.initSign(k);
                o.put("init", true);
            } catch (Throwable t) {
                o.put("init", false);
                o.put("initError", ProbeUtil.exc(t));
                return o;
            }
            s.update(new byte[]{1, 2, 3});
            try {
                s.sign();
                o.put("sign", true);
            } catch (Throwable t) {
                o.put("sign", false);
                o.put("signError", ProbeUtil.exc(t));
            }
        } catch (Throwable t) {
            try {
                o.put("error", ProbeUtil.exc(t));
            } catch (Exception ignore) {}
        }
        return o;
    }
}
