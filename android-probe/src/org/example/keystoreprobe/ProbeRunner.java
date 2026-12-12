package org.example.keystoreprobe;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.os.Build;
import android.security.ConfirmationPrompt;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Arrays;
import java.util.Collections;
import java.util.function.Consumer;
import java.util.function.Function;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;

class ProbeRunner {
    static final String TAG = "KeystoreProbe";
    static final String PFX = "kp_";

    final Context context;
    FileOutputStream out;
    KeyStore ks;
    int seq = 0;
    final SecureRandom rnd = new SecureRandom();

    interface KeyGen<K> {
        K generate() throws Exception;
    }

    interface Op<K> {
        boolean run(K key, String alias, JSONObject row) throws Exception;
    }

    ProbeRunner(Context context) {
        this.context = context;
    }

    void emit(JSONObject o) {
        try {
            o.put("seq", seq++);
            String s = o.toString();
            out.write((s + "\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
            Log.i(TAG, s.length() > 3000 ? s.substring(0, 3000) : s);
        } catch (Exception e) {
            Log.e(TAG, "emit", e);
        }
    }

    JSONObject keyInfo(SecretKey k) {
        JSONObject o = new JSONObject();
        try {
            KeyInfo ki = (KeyInfo) SecretKeyFactory.getInstance(k.getAlgorithm(), "AndroidKeyStore")
                .getKeySpec(k, KeyInfo.class);
            fillKeyInfo(o, k, ki);
        } catch (Throwable t) {
            keyInfoError(o, k, t);
        }
        return o;
    }

    JSONObject keyInfo(PrivateKey k) {
        JSONObject o = new JSONObject();
        try {
            KeyInfo ki = null;
            Exception last = null;
            for (String a : new String[]{k.getAlgorithm(), "EC", "XDH", "RSA"}) {
                try {
                    ki = KeyFactory.getInstance(a, "AndroidKeyStore").getKeySpec(k, KeyInfo.class);
                    break;
                } catch (Exception e) {
                    last = e;
                }
            }
            if (ki == null) {
                throw last;
            }
            fillKeyInfo(o, k, ki);
        } catch (Throwable t) {
            keyInfoError(o, k, t);
        }
        return o;
    }

    private static void fillKeyInfo(JSONObject o, Key k, KeyInfo ki) throws Exception {
        o.put("keyAlgorithm", k.getAlgorithm());
        o.put("securityLevel", ProbeUtil.secLevel(ki.getSecurityLevel()));
        o.put("isInsideSecureHardware", ki.isInsideSecureHardware());
        o.put("keySize", ki.getKeySize());
        o.put("origin", ki.getOrigin());
        o.put("purposes", ki.getPurposes());
        o.put("userAuthRequired", ki.isUserAuthenticationRequired());
        o.put("userAuthEnforcedBySecureHw", ki.isUserAuthenticationRequirementEnforcedBySecureHardware());
        o.put("trustedUserPresenceRequired", ki.isTrustedUserPresenceRequired());
        o.put("userConfirmationRequired", ki.isUserConfirmationRequired());
        o.put("invalidatedByBiometricEnrollment", ki.isInvalidatedByBiometricEnrollment());
        o.put("remainingUsageCount", ki.getRemainingUsageCount());
        o.put("digests", new JSONArray(Arrays.asList(ki.getDigests())));
    }

    private static void keyInfoError(JSONObject o, Key k, Throwable t) {
        try {
            o.put("keyInfoError", ProbeUtil.exc(t));
            o.put("keyAlgorithm", k.getAlgorithm());
        } catch (Exception ignore) {}
    }

    static String tierName(boolean sb) {
        return sb ? "StrongBox" : "TEE";
    }

    JSONObject base(String category, String test, boolean sb) {
        JSONObject o = new JSONObject();
        try {
            o.put("category", category);
            o.put("test", test);
            o.put("tier", tierName(sb));
        } catch (Exception ignore) {}
        return o;
    }

    String alias(String s) {
        return PFX + s + "_" + seq + "_" + Integer.toHexString(rnd.nextInt());
    }

    void runKeyPair(String category, String test, boolean sb, String aliasPrefix,
            String kpgAlg, int purposes, Consumer<KeyGenParameterSpec.Builder> tweak,
            Op<KeyPair> op) {
        final String alias = alias(aliasPrefix);
        run(category, test, sb, alias,
            () -> genKP(kpgAlg, spec(alias, purposes, tweak, sb)),
            kp -> keyInfo(kp.getPrivate()), op);
    }

    void runSecretKey(String category, String test, boolean sb, String aliasPrefix,
            String keyAlg, int purposes, Consumer<KeyGenParameterSpec.Builder> tweak,
            Op<SecretKey> op) {
        final String alias = alias(aliasPrefix);
        run(category, test, sb, alias,
            () -> genSecret(keyAlg, spec(alias, purposes, tweak, sb)),
            k -> keyInfo(k), op);
    }

    private <K> void run(String category, String test, boolean sb, String alias,
            KeyGen<K> gen, Function<K, JSONObject> info, Op<K> op) {
        JSONObject o = base(category, test, sb);
        long t0 = System.currentTimeMillis();
        try {
            K key = null;
            boolean genFailed = false;
            try {
                key = gen.generate();
                o.put("gen", true);
            } catch (Throwable t) {
                genFailed = true;
                o.put("gen", false);
                o.put("genError", ProbeUtil.exc(t));
            }
            o.put("genMs", System.currentTimeMillis() - t0);
            if (genFailed) {
                if (op == null) {
                    o.put("genOnly", true);
                } else {
                    o.put("op", false);
                }
            } else {
                o.put("keyInfo", info.apply(key));
                if (op == null) {
                    o.put("genOnly", true);
                } else {
                    try {
                        o.put("op", op.run(key, alias, o));
                    } catch (Throwable t) {
                        o.put("op", false);
                        o.put("opError", ProbeUtil.exc(t));
                    }
                }
            }
            o.put("ms", System.currentTimeMillis() - t0);
        } catch (Throwable t) {
            try {
                o.put("error", ProbeUtil.exc(t));
                if (!o.has("ms")) {
                    o.put("ms", System.currentTimeMillis() - t0);
                }
            } catch (Exception ignore) {}
        }
        emit(o);
    }

    void runAll() {
        try {
            File f = new File(context.getFilesDir(), "results.jsonl");
            out = new FileOutputStream(f, false);
            ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            cleanup("pre");
            env();
            for (boolean sb : new boolean[]{true, false}) {
                EcCases.ecCases(this, sb);
                EcCases.ed25519(this, sb);
                EcCases.x25519(this, sb);
                AttestationCases.attestKey(this, sb);
                RsaCases.rsaCases(this, sb);
                SymmetricCases.symmetricCases(this, sb);
                SymmetricCases.desede(this, sb);
                AttestationCases.attestationCases(this, sb);
                PolicyCases.policyCases(this, sb);
            }
            cleanup("post");
            JSONObject done = new JSONObject();
            done.put("category", "DONE");
            emit(done);
            out.close();
        } catch (Throwable t) {
            Log.e(TAG, "fatal", t);
            try {
                JSONObject o = new JSONObject();
                o.put("category", "FATAL");
                o.put("error", ProbeUtil.exc(t));
                emit(o);
                out.close();
            } catch (Exception ignore) {}
        }
    }

    void cleanup(String phase) throws Exception {
        int n = 0;
        for (String a : Collections.list(ks.aliases())) {
            if (a.startsWith(PFX)) {
                ks.deleteEntry(a);
                n++;
            }
        }
        int remaining = 0;
        for (String a : Collections.list(ks.aliases())) {
            if (a.startsWith(PFX)) {
                remaining++;
            }
        }
        int total = Collections.list(ks.aliases()).size();
        JSONObject o = new JSONObject();
        o.put("category", "CLEANUP");
        o.put("phase", phase);
        o.put("deleted", n);
        o.put("remainingProbeAliases", remaining);
        o.put("totalAliasesInAppKeystore", total);
        emit(o);
    }

    void env() throws Exception {
        JSONObject o = new JSONObject();
        o.put("category", "ENV");
        o.put("sdkInt", Build.VERSION.SDK_INT);
        o.put("release", Build.VERSION.RELEASE);
        o.put("securityPatch", Build.VERSION.SECURITY_PATCH);
        o.put("model", Build.MODEL);
        o.put("manufacturer", Build.MANUFACTURER);
        o.put("device", Build.DEVICE);
        o.put("socModel", Build.SOC_MODEL);
        PackageManager pm = context.getPackageManager();
        o.put("feature_strongbox_keystore", pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE));
        o.put("feature_hardware_keystore", pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE));
        o.put("feature_hardware_keystore_v400", pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 400));
        o.put("feature_hardware_keystore_v300", pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 300));
        o.put("feature_strongbox_keystore_v300", pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, 300));
        o.put("feature_strongbox_keystore_v400", pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, 400));
        o.put("feature_app_attest_key", pm.hasSystemFeature("android.hardware.keystore.app_attest_key"));
        KeyguardManager km = (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
        o.put("deviceSecure", km.isDeviceSecure());
        o.put("deviceLocked", km.isDeviceLocked());
        BiometricManager bm = (BiometricManager) context.getSystemService(Context.BIOMETRIC_SERVICE);
        try {
            o.put("canAuth_BIOMETRIC_STRONG",
                bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG));
        } catch (Throwable t) {
            o.put("canAuth_BIOMETRIC_STRONG", ProbeUtil.exc(t));
        }
        try {
            o.put("canAuth_DEVICE_CREDENTIAL",
                bm.canAuthenticate(BiometricManager.Authenticators.DEVICE_CREDENTIAL));
        } catch (Throwable t) {
            o.put("canAuth_DEVICE_CREDENTIAL", ProbeUtil.exc(t));
        }
        try {
            o.put("confirmationPromptSupported", ConfirmationPrompt.isSupported(context));
        } catch (Throwable t) {
            o.put("confirmationPromptSupported", ProbeUtil.exc(t));
        }
        JSONArray provs = new JSONArray();
        for (Provider p : Security.getProviders()) {
            provs.put(p.getName() + " " + p.getVersion());
        }
        o.put("providers", provs);
        emit(o);
    }

    private static KeyGenParameterSpec spec(String alias, int purposes,
            Consumer<KeyGenParameterSpec.Builder> tweak, boolean sb) {
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(alias, purposes);
        tweak.accept(builder);
        builder.setIsStrongBoxBacked(sb);
        return builder.build();
    }

    KeyPair genKP(String kpgAlg, KeyGenParameterSpec spec) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(kpgAlg, "AndroidKeyStore");
        kpg.initialize(spec);
        return kpg.generateKeyPair();
    }

    private SecretKey genSecret(String alg, KeyGenParameterSpec spec) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance(alg, "AndroidKeyStore");
        kg.init(spec);
        return kg.generateKey();
    }
}
