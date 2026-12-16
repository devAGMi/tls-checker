package com.example.tlsdiagnostic;

import android.content.Context;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import org.json.*;

final class CtPublicLogs {
    private record Log(String name, String operator, String kind, byte[] key) {}
    static void appendReport(Context context, StringBuilder out, Certificate[] chain) {
        try {
            if (chain.length == 0 || !(chain[0] instanceof X509Certificate)) return;
            X509Certificate leaf = (X509Certificate)chain[0];
            byte[] raw = leaf.getExtensionValue(SctInspector.OID);
            if (raw == null) { out.append("Independent SCT verification: no embedded SCTs\n"); return; }
            JSONObject snapshot;
            try (InputStream in = context.getAssets().open("ct-public-logs.json")) {
                snapshot = new JSONObject(new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
            out.append("Public CT snapshot version: ").append(snapshot.getString("version")).append('\n');
            out.append("Public CT snapshot timestamp: ").append(snapshot.getString("timestamp")).append('\n');
            out.append("Public CT snapshot source blob: ").append(snapshot.getString("source_blob")).append('\n');
            out.append("Independent SCT verification: signatures only; not inclusion or Android policy\n");
            Map<String,Log> logs = new HashMap<>();
            JSONArray array = snapshot.getJSONArray("logs");
            for (int i = 0; i < array.length(); i++) {
                JSONObject item = array.getJSONObject(i);
                String id = SctInspector.hex(Base64.getDecoder().decode(item.getString("log_id")));
                logs.put(id,new Log(item.getString("description"),item.getString("operator"),
                    item.getString("kind"),Base64.getDecoder().decode(item.getString("key"))));
            }
            X509Certificate issuer = chain.length > 1 && chain[1] instanceof X509Certificate
                ? (X509Certificate)chain[1] : null;
            int index = 0, valid = 0, invalid = 0, other = 0;
            for (SctInspector.Entry entry : SctInspector.parse(raw)) {
                String prefix = "SCT[" + (++index) + "] ";
                String status;
                Log log = logs.get(entry.logId());
                if (entry.version() != 0) status = "UNSUPPORTED_VERSION";
                else if (log == null) status = "UNKNOWN_LOG";
                else {
                    out.append(prefix).append("public log: ").append(log.name()).append('\n');
                    out.append(prefix).append("operator: ").append(log.operator()).append('\n');
                    out.append(prefix).append("log type: ").append(log.kind()).append('\n');
                    if (issuer == null) status = "ISSUER_UNAVAILABLE";
                    else try { status = SctVerifier.verify(leaf,issuer,entry,log.key()); }
                    catch (Exception e) { status = "VERIFICATION_ERROR (" + e.getClass().getSimpleName() + ")"; }
                }
                out.append(prefix).append("independent signature: ").append(status).append('\n');
                if (status.equals("VALID")) valid++;
                else if (status.equals("INVALID")) invalid++;
                else other++;
            }
            out.append("Independent SCT summary: valid=").append(valid).append(" invalid=").append(invalid).append(" other=").append(other).append('\n');
        } catch (Exception e) {
            out.append("Independent SCT verification unavailable: ").append(e.getClass().getSimpleName()).append(": ").append(e.getMessage()).append('\n');
        }
    }
}
