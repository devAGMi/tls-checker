package com.example.tlsdiagnostic;

import java.io.*;
import java.util.Arrays;
import java.util.List;

public final class SctInspectorTest {
    // Synthetic parser fixtures only: these signatures are intentionally not valid.
    private static byte[] octets(byte[] bytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(4);
        if (bytes.length < 128) out.write(bytes.length);
        else if (bytes.length < 256) { out.write(129); out.write(bytes.length); }
        else { out.write(130); out.write(bytes.length >>> 8); out.write(bytes.length); }
        out.write(bytes);
        return out.toByteArray();
    }
    private static byte[] fixture(int id) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream s = new DataOutputStream(buffer);
        s.writeByte(0); byte[] logId = new byte[32]; Arrays.fill(logId, (byte)id); s.write(logId);
        s.writeLong(1797392305792L);
        s.writeShort(8); s.write(new byte[8]);
        s.writeByte(4); s.writeByte(3); s.writeShort(70); s.write(new byte[70]);
        return buffer.toByteArray();
    }
    private static byte[] wrap(byte[]... entries) throws IOException {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        DataOutputStream list = new DataOutputStream(data);
        for (byte[] entry : entries) { list.writeShort(entry.length); list.write(entry); }
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(encoded);
        out.writeShort(data.size()); out.write(data.toByteArray());
        return octets(octets(encoded.toByteArray()));
    }
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
    private static void rejects(byte[] bytes) throws Exception {
        try { SctInspector.parse(bytes); }
        catch (IOException expected) { return; }
        throw new AssertionError("Accepted malformed fixture");
    }
    public static void main(String[] args) throws Exception {
        byte[] a = fixture(1), b = fixture(2);
        byte[] valid = wrap(a,b);
        List<SctInspector.Entry> parsed = SctInspector.parse(valid);
        check(parsed.size() == 2, "count");
        check(!parsed.get(0).logId().equals(parsed.get(1).logId()), "distinct IDs");
        check(parsed.get(0).logId().equals("01".repeat(32)), "log ID");
        check(parsed.get(0).timestamp() == 1797392305792L, "timestamp");
        check(parsed.get(0).extensionLength() == 8, "extensions");
        check(parsed.get(0).hashAlgorithm() == 4 && parsed.get(0).signatureAlgorithm() == 3, "algorithms");
        check(parsed.get(0).signatureLength() == 70, "signature length");
        check(SctInspector.parse(wrap(new byte[]{1})).get(0).version() == 1, "unknown version");
        rejects(Arrays.copyOf(valid,valid.length-1));
        rejects(wrap(Arrays.copyOf(a,a.length-1)));
        rejects(wrap(new byte[0]));
        rejects(wrap());
        rejects(new byte[]{4,(byte)128,0,0});
        rejects(new byte[]{4,(byte)129,1,0});
        System.out.println("SCT parser self-tests passed");
    }
}
