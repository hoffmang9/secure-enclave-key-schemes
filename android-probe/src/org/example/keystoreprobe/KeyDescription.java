package org.example.keystoreprobe;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Arrays;

public final class KeyDescription {
    public static final String OID = "1.3.6.1.4.1.11129.2.1.17";

    private static final int TAG_BOOLEAN = 1;
    private static final int TAG_INTEGER = 2;
    private static final int TAG_OCTET_STRING = 4;
    private static final int TAG_ENUMERATED = 10;
    private static final int TAG_SEQUENCE = 16;

    private KeyDescription() {}

    public static JSONObject parse(byte[] extValue, byte[] expectedChallenge) {
        JSONObject out = new JSONObject();
        try {
            if (extValue == null) {
                throw new IllegalArgumentException("missing key description extension");
            }
            Tlv wrapped = new Reader(extValue).read();
            if (wrapped.tag != TAG_OCTET_STRING) {
                throw new IllegalArgumentException("extension is not an OCTET STRING");
            }
            Tlv description = new Reader(wrapped.value).read();
            if (description.tag != TAG_SEQUENCE) {
                throw new IllegalArgumentException("key description is not a SEQUENCE");
            }
            Reader r = new Reader(description.value);
            out.put("attestationVersion", longValue(r.read()));
            out.put("attestationSecurityLevel", securityLevelName(longValue(r.read())));
            out.put("keymintVersion", longValue(r.read()));
            out.put("keymintSecurityLevel", securityLevelName(longValue(r.read())));
            byte[] challenge = octetValue(r.read());
            out.put("challengeMatches",
                expectedChallenge != null && Arrays.equals(challenge, expectedChallenge));
            out.put("uniqueIdLen", octetValue(r.read()).length);
            out.put("softwareEnforced", parseAuthorizationList(r.read()));
            out.put("hardwareEnforced", parseAuthorizationList(r.read()));
        } catch (Throwable t) {
            JSONObject error = new JSONObject();
            try {
                error.put("parseError", t.getClass().getName());
            } catch (Exception ignore) {}
            return error;
        }
        return out;
    }

    private static JSONObject parseAuthorizationList(Tlv list) throws Exception {
        if (list.tag != TAG_SEQUENCE) {
            throw new IllegalArgumentException("authorization list is not a SEQUENCE");
        }
        JSONObject out = new JSONObject();
        JSONArray otherTags = new JSONArray();
        Reader r = new Reader(list.value);
        while (r.hasMore()) {
            Tlv t = r.read();
            switch (t.tag) {
                case 1:
                    out.put("purpose", intArray(inner(t)));
                    break;
                case 2:
                    out.put("algorithm", longValue(inner(t)));
                    break;
                case 3:
                    out.put("keySize", longValue(inner(t)));
                    break;
                case 5:
                    out.put("digest", intArray(inner(t)));
                    break;
                case 6:
                    out.put("padding", intArray(inner(t)));
                    break;
                case 10:
                    out.put("ecCurve", longValue(inner(t)));
                    break;
                case 503:
                    out.put("noAuthRequired", true);
                    break;
                case 506:
                    out.put("allowWhileOnBody", true);
                    break;
                case 507:
                    out.put("trustedUserPresenceRequired", true);
                    break;
                case 508:
                    out.put("trustedConfirmationRequired", true);
                    break;
                case 509:
                    out.put("unlockedDeviceRequired", true);
                    break;
                case 701:
                    out.put("creationDateTime", longValue(inner(t)));
                    break;
                case 702:
                    out.put("origin", longValue(inner(t)));
                    break;
                case 704:
                    out.put("rootOfTrust", parseRootOfTrust(inner(t)));
                    break;
                case 705:
                    out.put("osVersion", longValue(inner(t)));
                    break;
                case 706:
                    out.put("osPatchLevel", longValue(inner(t)));
                    break;
                case 709:
                    out.put("attestationApplicationId",
                        "(present, " + inner(t).value.length + "B)");
                    break;
                case 718:
                    out.put("vendorPatchLevel", longValue(inner(t)));
                    break;
                case 719:
                    out.put("bootPatchLevel", longValue(inner(t)));
                    break;
                case 724:
                    out.put("moduleHash", "present");
                    break;
                default:
                    otherTags.put(t.tag);
                    break;
            }
        }
        if (otherTags.length() > 0) {
            out.put("otherTags", otherTags);
        }
        return out;
    }

    private static JSONObject parseRootOfTrust(Tlv t) throws Exception {
        if (t.tag != TAG_SEQUENCE) {
            throw new IllegalArgumentException("rootOfTrust is not a SEQUENCE");
        }
        JSONObject out = new JSONObject();
        Reader r = new Reader(t.value);
        int octetStrings = 0;
        while (r.hasMore()) {
            Tlv child = r.read();
            if (child.tag == TAG_BOOLEAN) {
                out.put("deviceLocked", boolValue(child));
            } else if (child.tag == TAG_ENUMERATED) {
                out.put("verifiedBootState", bootStateName(longValue(child)));
            } else if (child.tag == TAG_OCTET_STRING) {
                octetStrings++;
                if (octetStrings == 1) {
                    out.put("verifiedBootKeyPresent", child.value.length > 0);
                } else if (octetStrings == 2) {
                    out.put("verifiedBootHashPresent", child.value.length > 0);
                }
            }
        }
        return out;
    }

    private static JSONArray intArray(Tlv t) throws Exception {
        JSONArray arr = new JSONArray();
        Reader r = new Reader(t.value);
        while (r.hasMore()) {
            arr.put(longValue(r.read()));
        }
        return arr;
    }

    private static Tlv inner(Tlv t) {
        Reader r = new Reader(t.value);
        if (!r.hasMore()) {
            throw new IllegalArgumentException("empty explicit value for tag " + t.tag);
        }
        return r.read();
    }

    private static long longValue(Tlv t) {
        if (t.tag != TAG_INTEGER && t.tag != TAG_ENUMERATED) {
            throw new IllegalArgumentException(
                "expected INTEGER/ENUMERATED, got tag " + t.tag);
        }
        byte[] v = t.value;
        if (v.length == 0) {
            throw new IllegalArgumentException("empty INTEGER");
        }
        if (v.length > 8) {
            throw new IllegalArgumentException("INTEGER too large");
        }
        long value = (v[0] & 0x80) == 0 ? 0 : -1;
        for (byte b : v) {
            value = (value << 8) | (b & 0xFF);
        }
        return value;
    }

    private static byte[] octetValue(Tlv t) {
        if (t.tag != TAG_OCTET_STRING) {
            throw new IllegalArgumentException(
                "expected OCTET STRING, got tag " + t.tag);
        }
        return t.value;
    }

    private static boolean boolValue(Tlv t) {
        if (t.tag != TAG_BOOLEAN) {
            throw new IllegalArgumentException("expected BOOLEAN, got tag " + t.tag);
        }
        if (t.value.length != 1) {
            throw new IllegalArgumentException("invalid BOOLEAN length");
        }
        return t.value[0] != 0;
    }

    private static String securityLevelName(long value) {
        switch ((int) value) {
            case 0: return "Software";
            case 1: return "TrustedEnvironment";
            case 2: return "StrongBox";
            default: return String.valueOf(value);
        }
    }

    private static String bootStateName(long value) {
        switch ((int) value) {
            case 0: return "Verified";
            case 1: return "SelfSigned";
            case 2: return "Unverified";
            case 3: return "Failed";
            default: return String.valueOf(value);
        }
    }

    private static final class Tlv {
        final int tag;
        final byte[] value;

        Tlv(int tag, byte[] source, int offset, int length) {
            this.tag = tag;
            this.value = Arrays.copyOfRange(source, offset, offset + length);
        }
    }

    private static final class Reader {
        private final byte[] data;
        private int pos;
        private final int end;

        Reader(byte[] data) {
            this(data, 0, data.length);
        }

        Reader(byte[] data, int offset, int length) {
            this.data = data;
            this.pos = offset;
            this.end = offset + length;
        }

        boolean hasMore() {
            return pos < end;
        }

        Tlv read() {
            int tag = readTag();
            int length = readLength();
            if (length < 0 || length > end - pos) {
                throw new IllegalArgumentException("truncated DER value");
            }
            Tlv tlv = new Tlv(tag, data, pos, length);
            pos += length;
            return tlv;
        }

        private int readTag() {
            if (pos >= end) {
                throw new IllegalArgumentException("truncated DER tag");
            }
            int first = data[pos++] & 0xFF;
            int tag = first & 0x1F;
            if (tag == 0x1F) {
                tag = 0;
                int b;
                do {
                    if (pos >= end) {
                        throw new IllegalArgumentException("truncated high tag number");
                    }
                    b = data[pos++] & 0xFF;
                    tag = (tag << 7) | (b & 0x7F);
                } while ((b & 0x80) != 0);
            }
            return tag;
        }

        private int readLength() {
            if (pos >= end) {
                throw new IllegalArgumentException("truncated DER length");
            }
            int first = data[pos++] & 0xFF;
            if ((first & 0x80) == 0) {
                return first;
            }
            int count = first & 0x7F;
            if (count == 0) {
                throw new IllegalArgumentException("indefinite DER length not supported");
            }
            if (count > 4) {
                throw new IllegalArgumentException("DER length too long");
            }
            long length = 0;
            for (int i = 0; i < count; i++) {
                if (pos >= end) {
                    throw new IllegalArgumentException("truncated DER length bytes");
                }
                length = (length << 8) | (data[pos++] & 0xFF);
            }
            if (length > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("DER length out of range");
            }
            return (int) length;
        }
    }
}
