package com.example.tlsdiagnostic;

import android.content.Context;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.URL;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import okhttp3.Call;
import okhttp3.Connection;
import okhttp3.EventListener;
import okhttp3.Handshake;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

final class OkHttpProbe {
    private OkHttpProbe() {}
    static void connect(Context context, StringBuilder report, URL endpoint) throws Exception {
        report.append("HTTP client: OkHttp 5.3.2\nHTTPS test: ").append(endpoint.getHost()).append('\n');
        ProxySelector selector = ProxySelector.getDefault();
        report.append("Proxy selector: ").append(selector == null ? "none" : selector.select(endpoint.toURI())).append('\n');
        AtomicReference<Proxy.Type> selected = new AtomicReference<>();
        // No custom SSLContext, trust manager, hostname verifier, proxy override or pinning.
        OkHttpClient client = new OkHttpClient.Builder()
                .followRedirects(false)
                .followSslRedirects(false)
                .retryOnConnectionFailure(false)
                .connectTimeout(15, TimeUnit.SECONDS)
                .readTimeout(15, TimeUnit.SECONDS)
                .callTimeout(30, TimeUnit.SECONDS)
                .eventListener(new EventListener() {
                    @Override public void connectionAcquired(Call call, Connection connection) {
                        selected.set(connection.route().proxy().type());
                    }
                }).build();
        try (Response response = client.newCall(new Request.Builder()
                .url(endpoint).get().build()).execute()) {
            report.append("HTTPS SUCCESS; HTTP status=").append(response.code()).append('\n');
            Proxy.Type type = selected.get();
            report.append("HTTPS using proxy: ").append(type == null ? "unknown" : Boolean.toString(type != Proxy.Type.DIRECT)).append('\n');
            report.append("HTTP protocol: ").append(response.protocol()).append('\n');
            Handshake handshake = response.handshake();
            if (handshake == null) {
                report.append("TLS handshake info: unavailable\n");
                return;
            }
            report.append("Cipher suite: ").append(handshake.cipherSuite().javaName()).append('\n');
            report.append("TLS version: ").append(handshake.tlsVersion().javaName()).append('\n');
            List<Certificate> chain = handshake.peerCertificates();
            for (Certificate cert : chain) {
                if (!(cert instanceof X509Certificate)) continue;
                X509Certificate x = (X509Certificate) cert;
                StringBuilder hex = new StringBuilder();
                for (byte b : MessageDigest.getInstance("SHA-256").digest(x.getEncoded()))
                    hex.append(String.format(Locale.ROOT, "%02X", b & 255));
                report.append("Peer subject: ").append(x.getSubjectX500Principal())
                        .append("\nPeer issuer: ").append(x.getIssuerX500Principal())
                        .append("\nPeer SHA256: ").append(hex).append('\n');
            }
            if (!chain.isEmpty() && chain.get(0) instanceof X509Certificate) {
                SctInspector.appendReport(report, (X509Certificate) chain.get(0));
                CtPublicLogs.appendReport(context, report, chain.toArray(new Certificate[0]));
            } else report.append("Embedded SCT status: leaf unavailable\n");
        } finally {
            client.connectionPool().evictAll();
            client.dispatcher().executorService().shutdown();
        }
    }
}
