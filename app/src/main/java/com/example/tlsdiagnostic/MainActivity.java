package com.example.tlsdiagnostic;

import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.security.NetworkSecurityPolicy;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.text.InputType;
import android.view.View;
import android.view.WindowInsets;
import android.widget.*;
import java.io.*;
import java.net.*;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.*;
import javax.net.ssl.*;

public final class MainActivity extends Activity {
    private EditText url, fingerprint;
    private TextView output;
    private Button scan, test;
    private boolean busy;
    private static final String LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK";
    private static final int REQUEST_LOCAL_NETWORK = 37;
    private Button lan;
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout root = new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL);
        int p = (int)(16 * getResources().getDisplayMetrics().density);
        root.setPadding(p,p,p,p);
        root.setOnApplyWindowInsetsListener((v,i)-> {
            android.graphics.Insets in = i.getInsets(WindowInsets.Type.systemBars());
            v.setPadding(p+in.left,p+in.top,p+in.right,p+in.bottom); return i;
        });
        // WindowInsets.Type requires API 30; the diagnostic targets devices >= 36.
        TextView title = new TextView(this); title.setText(getApplicationInfo().loadLabel(getPackageManager())); title.setTextSize(22); root.addView(title);
        TextView note = new TextView(this); note.setText("Usar solamente un servidor HTTPS de prueba propio o autorizado, sin credenciales. No modifica el sistema ni requiere root."); root.addView(note);
        url = new EditText(this); url.setSingleLine(true); url.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI); url.setHint("https://servidor-de-prueba.example/"); root.addView(url);
        fingerprint = new EditText(this); fingerprint.setSingleLine(true); fingerprint.setHint("Fingerprint SHA-256 de la CA (opcional)"); fingerprint.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS); root.addView(fingerprint);
        scan = new Button(this); scan.setText("Inspeccionar almacén"); root.addView(scan);
        test = new Button(this); test.setText("Inspeccionar y probar HTTPS"); root.addView(test);
        if (requiresLocalNetworkPermission()) {
            lan = new Button(this);
            root.addView(lan);
            lan.setOnClickListener(v -> {
                if (checkSelfPermission(LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED) {
                    requestPermissions(new String[]{LOCAL_NETWORK}, REQUEST_LOCAL_NETWORK);
                }
            });
            refreshLanButton();
        }
        Button copy = new Button(this); copy.setText("Copiar informe"); root.addView(copy);
        output = new TextView(this); output.setTextIsSelectable(true); output.setTypeface(Typeface.MONOSPACE); output.setTextSize(12);
        ScrollView scroll = new ScrollView(this); scroll.addView(output); root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        setContentView(root);
        scan.setOnClickListener(v -> run(false)); test.setOnClickListener(v -> run(true));
        copy.setOnClickListener(v -> { ClipboardManager cm=(ClipboardManager)getSystemService(Context.CLIPBOARD_SERVICE); cm.setPrimaryClip(ClipData.newPlainText("TLS diagnostic",output.getText())); });
        output.setText("Introduce el fingerprint X.509 para buscar tu CA. La inspección no realiza conexiones de red.");
    }
    private boolean requiresLocalNetworkPermission() {
        return Build.VERSION.SDK_INT >= 37 && getApplicationInfo().targetSdkVersion >= 37;
    }
    private String lanPermissionStatus() {
        if (!requiresLocalNetworkPermission()) return "not required for this OS/target";
        return checkSelfPermission(LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED ? "granted" : "denied";
    }
    private void refreshLanButton() {
        if (lan == null) return;
        boolean granted = checkSelfPermission(LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED;
        lan.setText(granted ? "Red local: permiso concedido" : "Conceder permiso de red local");
        lan.setEnabled(!granted);
    }
    @Override protected void onResume() {
        super.onResume();
        refreshLanButton();
    }
    @Override public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQUEST_LOCAL_NETWORK) {
            refreshLanButton();
            Toast.makeText(this, "Permiso de red local: " + lanPermissionStatus(), Toast.LENGTH_LONG).show();
        }
    }
    private void run(boolean network) {
        if (busy) return;
        final String address=url.getText().toString().trim();
        final String fp=fingerprint.getText().toString().replace(":","").replaceAll("\\s+","").toUpperCase(Locale.ROOT);
        if (!fp.isEmpty() && !fp.matches("[0-9A-F]{64}")) { fingerprint.setError("Se requieren 64 caracteres hexadecimales"); return; }
        final URL endpoint;
        try {
            endpoint=(network || !address.isEmpty()) ? new URL(address) : null;
            if (endpoint != null && (!"https".equalsIgnoreCase(endpoint.getProtocol()) || endpoint.getHost().isEmpty() || endpoint.getUserInfo()!=null || endpoint.getQuery()!=null || endpoint.getRef()!=null)) throw new IllegalArgumentException("HTTPS sin usuario, query ni fragmento");
        } catch(Exception e) { url.setError("URL HTTPS de pruebas sin credenciales ni query"); return; }
        busy=true; scan.setEnabled(false); test.setEnabled(false); output.setText("Ejecutando diagnóstico…");
        new Thread(()-> {
            StringBuilder report=new StringBuilder();
            report.append("TLS Diagnostic 1.5\n").append("Package: ").append(getPackageName()).append('\n').append("Android: ").append(Build.VERSION.RELEASE).append(" SDK=").append(Build.VERSION.SDK_INT).append(" targetSdk=").append(getApplicationInfo().targetSdkVersion).append('\n').append("Debuggable: ").append((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE)!=0).append('\n').append("PID: ").append(android.os.Process.myPid()).append('\n');
            report.append("Local network permission: ").append(lanPermissionStatus()).append('\n');
            report.append("Provider order: "); for(Provider provider:Security.getProviders()) report.append(provider.getName()).append(' '); report.append('\n');
            try { inspectStore(report,fp); } catch(Exception e) { report.append("AndroidCAStore error:\n"); exception(report,e); }
            try { inspectTrust(report,fp); } catch(Exception e) { report.append("TrustManager error:\n"); exception(report,e); }
            if(endpoint != null) inspectCtPolicy(report,endpoint.getHost());
            else report.append("CT policy: not checked (enter a test URL)\n");
            if(network) try {
                if (getPackageName().endsWith(".okhttp37")) OkHttpProbe.connect(this, report, endpoint);
                else { report.append("HTTP client: HttpsURLConnection\n"); connect(report,endpoint); }
            } catch(Exception e) { report.append("HTTPS FAILED:\n"); exception(report,e); }
            runOnUiThread(()-> {output.setText(report.toString()); logReport(report.toString()); busy=false; scan.setEnabled(true); test.setEnabled(true); });
        },"tls-diagnostic").start();
    }
    private static String sha256(X509Certificate c) throws Exception {
        byte[] bytes=MessageDigest.getInstance("SHA-256").digest(c.getEncoded()); StringBuilder b=new StringBuilder(); for(byte v:bytes) b.append(String.format(Locale.ROOT,"%02X",v & 255)); return b.toString();
    }
    private static void inspectStore(StringBuilder r,String fp) throws Exception {
        KeyStore ks=KeyStore.getInstance("AndroidCAStore"); ks.load(null); int system=0,user=0,other=0,matched=0,unreadable=0;
        Enumeration<String> aliases=ks.aliases(); while(aliases.hasMoreElements()) {
            String alias=aliases.nextElement(); if(alias.startsWith("system:")) system++; else if(alias.startsWith("user:")) user++; else other++;
            Certificate c=ks.getCertificate(alias); if(!(c instanceof X509Certificate)) { unreadable++; continue; }
            X509Certificate x=(X509Certificate)c;
            if(!fp.isEmpty() && fp.equals(sha256(x))) {matched++; r.append("MATCH AndroidCAStore: ").append(alias).append(" | ").append(x.getSubjectX500Principal()).append('\n');}
        }
        r.append("AndroidCAStore aliases: system=").append(system).append(" user=").append(user).append(" other=").append(other).append(" unreadable=").append(unreadable).append('\n');
        if(!fp.isEmpty()) r.append("Fingerprint matches: ").append(matched).append('\n');
    }
    private static void inspectTrust(StringBuilder r,String fp) throws Exception {
        TrustManagerFactory factory=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); factory.init((KeyStore)null);
        r.append("TrustManagerFactory: ").append(factory.getProvider().getName()).append('/').append(factory.getAlgorithm()).append('\n');
        for(TrustManager manager:factory.getTrustManagers()) if(manager instanceof X509TrustManager) {
            X509Certificate[] issuers=((X509TrustManager)manager).getAcceptedIssuers(); int matches=0;
            for(X509Certificate x:issuers) if(!fp.isEmpty() && fp.equals(sha256(x))) matches++;
            r.append("TrustManager: ").append(manager.getClass().getName()).append(" acceptedIssuers=").append(issuers.length).append('\n');
            if(!fp.isEmpty()) r.append("Fingerprint in acceptedIssuers: ").append(matches).append('\n');
        }
        r.append("Note: acceptedIssuers is diagnostic, not proof of domain-specific trust.\n");
    }
    // Public, read-only Android API (introduced in API 36).
    // Query this process's effective policy for exactly the requested host.
    private static void inspectCtPolicy(StringBuilder r,String hostname) {
        r.append("CT hostname: ").append(hostname).append('\n');
        try {
            boolean required=NetworkSecurityPolicy.getInstance()
                    .isCertificateTransparencyVerificationRequired(hostname);
            r.append("CT verification required: ").append(required).append('\n');
            r.append("CT policy source: Android NetworkSecurityPolicy\n");
        } catch (RuntimeException | LinkageError e) {
            r.append("CT verification required: unknown\n");
            exception(r,e);
        }
    }
    // Avoid Android's per-entry log size limit truncating exception chains.
    private static void logReport(String report) {
        for(String line:report.split("\\n",-1)) {
            for(int offset=0;offset<line.length();offset+=1000) {
                android.util.Log.i("TLS-Diagnostic",line.substring(offset,Math.min(offset+1000,line.length())));
            }
        }
    }
    private void connect(StringBuilder r,URL endpoint) throws Exception {
        r.append("HTTPS test: ").append(endpoint.getHost()).append('\n');
        try {
            ProxySelector selector = ProxySelector.getDefault();
            r.append("Proxy selector: ").append(selector == null ? "none" : selector.select(endpoint.toURI())).append('\n');
        } catch (Exception e) {
            r.append("Proxy selector: unknown (").append(e.getClass().getSimpleName()).append(")\n");
        }
        HttpsURLConnection conn=(HttpsURLConnection)endpoint.openConnection();
        try {
            conn.setInstanceFollowRedirects(false); conn.setConnectTimeout(15000); conn.setReadTimeout(15000); conn.setUseCaches(false); conn.setRequestMethod("GET");
            // Default platform SSL socket factory and hostname verifier are retained.
            int code=conn.getResponseCode(); r.append("HTTPS SUCCESS; HTTP status=").append(code).append('\n');
            r.append("HTTPS using proxy: ").append(conn.usingProxy()).append('\n');
            r.append("Cipher suite: ").append(conn.getCipherSuite()).append('\n');
            Certificate[] peerChain = conn.getServerCertificates();
            for(Certificate cert:peerChain) if(cert instanceof X509Certificate) { X509Certificate x=(X509Certificate)cert; r.append("Peer subject: ").append(x.getSubjectX500Principal()).append("\nPeer issuer: ").append(x.getIssuerX500Principal()).append("\nPeer SHA256: ").append(sha256(x)).append('\n'); }
            if (peerChain.length > 0 && peerChain[0] instanceof X509Certificate) {
                SctInspector.appendReport(r, (X509Certificate)peerChain[0]);
                CtPublicLogs.appendReport(this, r, peerChain);
            } else r.append("Embedded SCT status: leaf unavailable\n");
        } finally { conn.disconnect(); }
    }
    private static void exception(StringBuilder r,Throwable t) { StringWriter sw=new StringWriter(); t.printStackTrace(new PrintWriter(sw)); r.append(sw.toString()).append('\n'); }
}
