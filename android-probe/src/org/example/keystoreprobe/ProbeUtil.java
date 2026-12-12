package org.example.keystoreprobe;

import android.security.KeyStoreException;
import android.security.keystore.KeyProperties;

import org.json.JSONArray;
import org.json.JSONObject;

import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

import javax.security.auth.x500.X500Principal;

final class ProbeUtil {
    static final DateTimeFormatter DATE_FORMAT =
        DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);

    private ProbeUtil() {}

    static JSONObject exc(Throwable t) {
        JSONObject o = new JSONObject();
        try {
            o.put("class", t.getClass().getName());
            o.put("message", String.valueOf(t.getMessage()));
            if (t instanceof KeyStoreException) {
                KeyStoreException k = (KeyStoreException) t;
                o.put("numericErrorCode", k.getNumericErrorCode());
                o.put("transient", k.isTransientFailure());
            }
            Throwable c = t.getCause();
            int depth = 0;
            JSONArray causes = new JSONArray();
            while (c != null && depth < 5) {
                JSONObject co = new JSONObject();
                co.put("class", c.getClass().getName());
                co.put("message", String.valueOf(c.getMessage()));
                if (c instanceof KeyStoreException) {
                    KeyStoreException k = (KeyStoreException) c;
                    co.put("numericErrorCode", k.getNumericErrorCode());
                }
                causes.put(co);
                c = c.getCause();
                depth++;
            }
            if (causes.length() > 0) {
                o.put("causes", causes);
            }
        } catch (Exception ignore) {}
        return o;
    }

    static String secLevel(int l) {
        switch (l) {
            case KeyProperties.SECURITY_LEVEL_STRONGBOX: return "STRONGBOX";
            case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return "TRUSTED_ENVIRONMENT";
            case KeyProperties.SECURITY_LEVEL_SOFTWARE: return "SOFTWARE";
            case KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE: return "UNKNOWN_SECURE";
            case KeyProperties.SECURITY_LEVEL_UNKNOWN: return "UNKNOWN";
            default: return "?" + l;
        }
    }

    static String pubDesc(PublicKey p) {
        if (p instanceof ECPublicKey) {
            return "EC-" + ((ECPublicKey) p).getParams().getCurve().getField().getFieldSize();
        }
        if (p instanceof RSAPublicKey) {
            return "RSA-" + ((RSAPublicKey) p).getModulus().bitLength();
        }
        return p.getAlgorithm() + "(" + p.getFormat() + "," + p.getEncoded().length + "B)";
    }

    static String dateUtc(long epochMs) {
        return DATE_FORMAT.format(Instant.ofEpochMilli(epochMs));
    }

    static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    static String classifyName(X500Principal p) {
        if (p == null) {
            return "other";
        }
        String name = p.getName();
        List<String> rdns = splitRdns(name);
        String cn = null;
        String org = null;
        boolean deviceIntermediate = false;
        for (String rdn : rdns) {
            int eq = indexOfUnescaped(rdn, '=');
            if (eq < 0) {
                continue;
            }
            String key = rdn.substring(0, eq).trim();
            String value = unescape(rdn.substring(eq + 1).trim());
            if ("CN".equalsIgnoreCase(key)) {
                cn = value;
            } else if ("O".equalsIgnoreCase(key)) {
                org = value;
                if ("StrongBox".equals(value) || "TEE".equals(value)) {
                    deviceIntermediate = true;
                }
            }
        }
        if (deviceIntermediate) {
            return "device-intermediate";
        }
        if ("CN=Android Keystore Key".equals(name)) {
            return "keystore-key";
        }
        if ("Google LLC".equals(org) && cn != null) {
            return cn;
        }
        return "other";
    }

    static List<String> splitRdns(String s) {
        List<String> parts = new ArrayList<String>();
        StringBuilder cur = new StringBuilder();
        boolean escaped = false;
        boolean quoted = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (escaped) {
                cur.append(c);
                escaped = false;
            } else if (c == '\\') {
                cur.append(c);
                escaped = true;
            } else if (c == '"') {
                cur.append(c);
                quoted = !quoted;
            } else if (c == ',' && !quoted) {
                parts.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(c);
            }
        }
        parts.add(cur.toString());
        return parts;
    }

    static int indexOfUnescaped(String s, char target) {
        boolean escaped = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == target) {
                return i;
            }
        }
        return -1;
    }

    static String unescape(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        boolean escaped = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (escaped) {
                sb.append(c);
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
