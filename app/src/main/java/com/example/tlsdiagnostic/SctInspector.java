package com.example.tlsdiagnostic;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Read-only RFC 6962 v1 embedded SCT inspection. No trust decisions. */
public final class SctInspector {
    public static final String OID = "1.3.6.1.4.1.11129.2.4.2";
    private SctInspector() {}

    public record Entry(int version, String logId, long timestamp,
                        int extensionLength, int hashAlgorithm,
                        int signatureAlgorithm, int signatureLength, byte[] extensions, byte[] signatureBytes) {}

    // X509Certificate.getExtensionValue returns an outer DER OCTET STRING;
    // RFC 6962 section 3.3 specifies another OCTET STRING inside.
    static byte[] unwrapOctetString(byte[] input) throws IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(input));
        if (in.readUnsignedByte() != 4) throw new IOException("Expected DER OCTET STRING");
        int length = in.readUnsignedByte();
        if ((length & 128) != 0) {
            int count = length & 127;
            if (count < 1 || count > 3) throw new IOException("Invalid DER length");
            length = 0;
            for (int i = 0; i < count; i++) {
                int octet = in.readUnsignedByte();
                if (i == 0 && octet == 0) throw new IOException("Non-minimal DER length");
                length = (length << 8) | octet;
            }
            if (length < 128) throw new IOException("Non-minimal DER length");
        }
        if (length != in.available()) throw new IOException("DER length mismatch");
        return readExact(in, length);
    }

    private static byte[] readExact(DataInputStream in, int size) throws IOException {
        if (size < 0 || size > in.available()) throw new IOException("Truncated field");
        byte[] result = new byte[size];
        in.readFully(result);
        return result;
    }

    public static List<Entry> parse(byte[] extensionValue) throws IOException {
        byte[] wire = unwrapOctetString(unwrapOctetString(extensionValue));
        DataInputStream list = new DataInputStream(new ByteArrayInputStream(wire));
        int listLength = list.readUnsignedShort();
        if (listLength < 1 || listLength != list.available()) throw new IOException("Invalid SCT list length");
        List<Entry> entries = new ArrayList<>();
        while (list.available() > 0) {
            int size = list.readUnsignedShort();
            if (size == 0) throw new IOException("Empty SCT entry");
            DataInputStream sct = new DataInputStream(new ByteArrayInputStream(readExact(list, size)));
            int version = sct.readUnsignedByte();
            if (version != 0) {
                entries.add(new Entry(version, null, 0, 0, -1, -1, 0, new byte[0], new byte[0]));
                continue;
            }
            String logId = hex(readExact(sct, 32));
            long timestamp = sct.readLong();
            if (timestamp < 0) throw new IOException("Timestamp outside supported range");
            int extLength = sct.readUnsignedShort();
            byte[] extensions = readExact(sct, extLength);
            int hash = sct.readUnsignedByte();
            int signature = sct.readUnsignedByte();
            int sigLength = sct.readUnsignedShort();
            if (sigLength == 0) throw new IOException("Empty SCT signature");
            byte[] signatureBytes = readExact(sct, sigLength);
            if (sct.available() != 0) throw new IOException("Trailing SCT data");
            entries.add(new Entry(version, logId, timestamp, extLength, hash, signature, sigLength, extensions, signatureBytes));
        }
        return List.copyOf(entries);
    }

    static String hex(byte[] value) {
        char[] digits = "0123456789ABCDEF".toCharArray();
        char[] result = new char[value.length * 2];
        for (int i = 0; i < value.length; i++) {
            int b = value[i] & 255;
            result[i * 2] = digits[b >>> 4];
            result[i * 2 + 1] = digits[b & 15];
        }
        return new String(result);
    }

    private static String hashName(int n) {
        return switch (n) {
            case 4 -> "SHA-256"; case 5 -> "SHA-384"; case 6 -> "SHA-512";
            case 2 -> "SHA-1"; default -> "unknown";
        };
    }

    private static String signatureName(int n) {
        return switch (n) {
            case 1 -> "RSA"; case 2 -> "DSA"; case 3 -> "ECDSA"; default -> "unknown";
        };
    }

    public static void appendReport(StringBuilder out, X509Certificate leaf) {
        out.append("Embedded SCT OID: ").append(OID).append('\n');
        out.append("SCT scope: embedded leaf extension only; metadata, not independent verification\n");
        byte[] raw = leaf.getExtensionValue(OID);
        if (raw == null) {
            out.append("Embedded SCT status: absent\nEmbedded SCT count: 0\n");
            return;
        }
        try {
            List<Entry> entries = parse(raw);
            out.append("Embedded SCT status: parsed\nEmbedded SCT count: ").append(entries.size()).append('\n');
            Set<String> ids = new HashSet<>();
            int index = 0;
            for (Entry entry : entries) {
                String prefix = "SCT[" + (++index) + "] ";
                out.append(prefix).append("version: ").append(entry.version() == 0 ? "v1 (0)" : "unsupported (" + entry.version() + ")").append('\n');
                if (entry.version() != 0) continue;
                ids.add(entry.logId());
                out.append(prefix).append("log ID: ").append(entry.logId()).append('\n');
                out.append(prefix).append("timestamp UTC: ").append(Instant.ofEpochMilli(entry.timestamp())).append('\n');
                out.append(prefix).append("extensions bytes: ").append(entry.extensionLength()).append('\n');
                out.append(prefix).append("signature algorithm: ").append(signatureName(entry.signatureAlgorithm()))
                    .append(" / ").append(hashName(entry.hashAlgorithm())).append(" (")
                    .append(entry.signatureAlgorithm()).append('/').append(entry.hashAlgorithm()).append(")\n");
                out.append(prefix).append("signature bytes: ").append(entry.signatureLength()).append('\n');
            }
            out.append("Embedded SCT distinct v1 log IDs: ").append(ids.size()).append('\n');
        } catch (IOException | RuntimeException e) {
            out.append("Embedded SCT status: malformed or unsupported\n");
            out.append("Embedded SCT parse error: ").append(e.getMessage()).append('\n');
        }
    }
}
