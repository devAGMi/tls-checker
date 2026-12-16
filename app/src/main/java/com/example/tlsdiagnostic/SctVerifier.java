package com.example.tlsdiagnostic;

import java.io.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/** Independent, read-only SCT signature verification (RFC 6962 v1). */
final class SctVerifier {
    private static final byte[] SCT_OID = {0x2b,6,1,4,1,(byte)0xd6,0x79,2,4,2};
    private record Der(int tag, byte[] body, byte[] encoded) {}
    private static Der read(ByteArrayInputStream in) throws IOException {
        int before = in.available(), tag = in.read(), length = in.read();
        if (tag < 0 || length < 0 || (tag & 31) == 31) throw new IOException("Unsupported DER tag");
        if ((length & 128) != 0) {
            int n = length & 127; length = 0;
            if (n < 1 || n > 3) throw new IOException("Invalid DER length");
            for (int i = 0; i < n; i++) {
                int b = in.read();
                if (b < 0 || (i == 0 && b == 0)) throw new IOException("Invalid DER length");
                length = (length << 8) | b;
            }
            if (length < 128) throw new IOException("Non-minimal DER length");
        }
        if (length > in.available()) throw new IOException("Truncated DER");
        byte[] body = new byte[length];
        if (length > 0 && in.read(body, 0, length) != length) throw new IOException("Truncated DER");
        return new Der(tag, body, encode(tag,body));
    }
    private static byte[] encode(int tag, byte[] body) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int length = body.length;
        if (length < 128) out.write(length);
        else {
            int count = (32 - Integer.numberOfLeadingZeros(length) + 7) / 8;
            out.write(128 | count);
            for (int i = count - 1; i >= 0; i--) out.write(length >>> (8*i));
        }
        out.write(body); return out.toByteArray();
    }
    static byte[] withoutSctExtension(byte[] tbs) throws IOException {
        ByteArrayInputStream source = new ByteArrayInputStream(tbs);
        Der sequence = read(source);
        if (sequence.tag != 0x30 || source.available() != 0) throw new IOException("Invalid TBS sequence");
        ByteArrayInputStream fields = new ByteArrayInputStream(sequence.body);
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        int removed = 0, wrappers = 0;
        while (fields.available() > 0) {
            Der field = read(fields);
            if (field.tag != 0xa3) { result.write(field.encoded); continue; }
            if (++wrappers != 1) throw new IOException("Duplicate extension container");
            ByteArrayInputStream container = new ByteArrayInputStream(field.body);
            Der extensions = read(container);
            if (extensions.tag != 0x30 || container.available() != 0) throw new IOException("Invalid extension container");
            ByteArrayInputStream items = new ByteArrayInputStream(extensions.body);
            ByteArrayOutputStream kept = new ByteArrayOutputStream();
            while (items.available() > 0) {
                Der ext = read(items);
                if (ext.tag != 0x30) throw new IOException("Invalid extension");
                Der oid = read(new ByteArrayInputStream(ext.body));
                if (oid.tag != 6) throw new IOException("Invalid extension OID");
                if (Arrays.equals(oid.body,SCT_OID)) removed++;
                else kept.write(ext.encoded);
            }
            if (kept.size() > 0) result.write(encode(0xa3,encode(0x30,kept.toByteArray())));
        }
        if (removed != 1) throw new IOException("Expected exactly one SCT extension");
        return encode(0x30,result.toByteArray());
    }
    static String verify(X509Certificate leaf, X509Certificate issuer,
                         SctInspector.Entry sct, byte[] logKey) throws Exception {
        if (sct.version() != 0 || sct.hashAlgorithm() != 4 ||
                (sct.signatureAlgorithm() != 1 && sct.signatureAlgorithm() != 3)) return "UNSUPPORTED_ALGORITHM";
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        if (!SctInspector.hex(digest.digest(logKey)).equals(sct.logId())) return "LOG_KEY_ID_MISMATCH";
        if (!leaf.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) return "ISSUER_MISMATCH";
        try { leaf.verify(issuer.getPublicKey()); }
        catch (GeneralSecurityException e) { return "ISSUER_SIGNATURE_MISMATCH"; }
        boolean ec = sct.signatureAlgorithm() == 3;
        PublicKey publicKey = KeyFactory.getInstance(ec ? "EC" : "RSA").generatePublic(new X509EncodedKeySpec(logKey));
        byte[] tbs = withoutSctExtension(leaf.getTBSCertificate());
        if (tbs.length == 0 || tbs.length > 0xffffff) throw new IOException("Invalid TBS length");
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream input = new DataOutputStream(buffer);
        input.writeByte(0); input.writeByte(0);
        input.writeLong(sct.timestamp());
        input.writeShort(1); // precert_entry
        input.write(digest.digest(issuer.getPublicKey().getEncoded()));
        input.writeByte(tbs.length >>> 16); input.writeShort(tbs.length & 0xffff);
        input.write(tbs);
        input.writeShort(sct.extensions().length); input.write(sct.extensions());
        Signature signature = Signature.getInstance(ec ? "SHA256withECDSA" : "SHA256withRSA");
        signature.initVerify(publicKey); signature.update(buffer.toByteArray());
        return signature.verify(sct.signatureBytes()) ? "VALID" : "INVALID";
    }
}
