package com.example.tlsdiagnostic;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.security.NetworkSecurityPolicy;
import android.text.InputType;
import android.view.WindowInsets;
import android.webkit.*;
import android.widget.*;
import java.io.ByteArrayInputStream;
import java.net.ProxySelector;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.Locale;
import java.util.Map;

/** WebView diagnostic against one explicitly selected, authorized HTTPS lab URL. */
public final class WebViewActivity extends Activity {
    private static final String TAG = "TLS-Diagnostic";
    private static final String LAN = "android.permission.ACCESS_LOCAL_NETWORK";
    private EditText address;
    private Button load, permission;
    private TextView report;
    private FrameLayout panel;
    private WebView web;
    private boolean finished;
    private static final int LAN_REQUEST = 37;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int p = (int)(12 * getResources().getDisplayMetrics().density);
        root.setPadding(p,p,p,p);
        root.setOnApplyWindowInsetsListener((v,i) -> {
            android.graphics.Insets in = i.getInsets(WindowInsets.Type.systemBars());
            v.setPadding(p+in.left,p+in.top,p+in.right,p+in.bottom);
            return i;
        });
        TextView title = new TextView(this);
        title.setText("TLS Test E - WebView 37");
        title.setTextSize(22);
        root.addView(title);
        TextView note = new TextView(this);
        note.setText("Únicamente URL HTTPS propia o autorizada, sin credenciales ni redirecciones.");
        root.addView(note);
        address = new EditText(this);
        address.setSingleLine(true);
        address.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        address.setHint("https://servidor-de-prueba.example/");
        root.addView(address);

        LinearLayout controls = new LinearLayout(this);
        load = new Button(this);
        load.setText("Abrir HTTPS");
        controls.addView(load, new LinearLayout.LayoutParams(0,-2,1));
        Button copy = new Button(this);
        copy.setText("Copiar informe");
        controls.addView(copy, new LinearLayout.LayoutParams(0,-2,1));
        root.addView(controls);
        permission = new Button(this);
        permission.setOnClickListener(v -> requestPermissions(new String[]{LAN}, LAN_REQUEST));
        root.addView(permission);
        refreshPermission();

        report = new TextView(this);
        report.setTypeface(Typeface.MONOSPACE);
        report.setTextSize(12);
        report.setTextIsSelectable(true);
        ScrollView logScroll = new ScrollView(this);
        logScroll.addView(report);
        root.addView(logScroll, new LinearLayout.LayoutParams(-1,(int)(174 * getResources().getDisplayMetrics().density)));
        panel = new FrameLayout(this);
        root.addView(panel, new LinearLayout.LayoutParams(-1,0,1));
        setContentView(root);
        load.setOnClickListener(v -> start());
        copy.setOnClickListener(v -> {
            ClipboardManager clipboard = (ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(ClipData.newPlainText("TLS WebView diagnostic", report.getText()));
        });
    }

    @Override public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == LAN_REQUEST) refreshPermission();
    }
    @Override protected void onResume() {
        super.onResume();
        if (permission != null) refreshPermission();
    }
    private boolean needsLan() {
        return Build.VERSION.SDK_INT >= 37 && getApplicationInfo().targetSdkVersion >= 37;
    }
    private String lanStatus() {
        if (!needsLan()) return "not required";
        return checkSelfPermission(LAN) == PackageManager.PERMISSION_GRANTED ? "granted" : "denied";
    }
    private void refreshPermission() {
        boolean granted = "granted".equals(lanStatus());
        permission.setText("Red local: " + lanStatus());
        permission.setEnabled(needsLan() && !granted);
    }
    private void log(String value) {
        report.append(value);
        report.append("\n");
        for (String line : value.split("\\n", -1)) {
            for (int off = 0; off < line.length(); off += 1000)
                android.util.Log.i(TAG, line.substring(off, Math.min(off + 1000,line.length())));
        }
    }
    private void disposeWeb() {
        WebView old = web;
        web = null;
        if (old != null) {
            old.stopLoading();
            panel.removeView(old);
            old.destroy();
        }
    }
    private boolean active(WebView view) { return web == view && !finished; }
    private void fail(WebView view, String why) {
        if (!active(view)) return;
        finished = true;
        log("WEBVIEW FAILED: " + why);
        view.stopLoading();
        load.setEnabled(true);
    }
    private void start() {
        final URI endpoint;
        try {
            endpoint = LabUrlPolicy.parse(address.getText().toString());
        } catch (IllegalArgumentException e) {
            address.setError("Introduce una URL HTTPS sin query, fragmento ni credenciales");
            return;
        }
        disposeWeb();
        report.setText("");
        log("TLS Diagnostic 1.6");
        log("Package: " + getPackageName());
        log("Android: " + Build.VERSION.RELEASE + " SDK=" + Build.VERSION.SDK_INT
                + " targetSdk=" + getApplicationInfo().targetSdkVersion);
        log("Local network permission: " + lanStatus());
        log("HTTP client: Android WebView (Chromium)");
        log("HTTPS test: " + endpoint.getHost());
        try {
            log("Platform CT verification required: " + NetworkSecurityPolicy.getInstance()
                    .isCertificateTransparencyVerificationRequired(endpoint.getHost()));
        } catch (RuntimeException | LinkageError e) {
            log("Platform CT verification required: unknown");
        }
        log("Platform policy is diagnostic; not proof of WebView CT enforcement.");
        try {
            ProxySelector selector = ProxySelector.getDefault();
            log("Proxy selector (Java, not WebView route): " + (selector == null ? "none" : selector.select(endpoint)));
        } catch (RuntimeException e) {
            log("Proxy selector: unknown");
        }

        try {
            WebView.setWebContentsDebuggingEnabled(false);
            web = new WebView(this);
            final WebView view = web;
            PackageInfo provider = WebView.getCurrentWebViewPackage();
            log("WebView provider: " + (provider == null ? "unknown"
                    : provider.packageName + " " + provider.versionName));
            WebSettings settings = view.getSettings();
            settings.setJavaScriptEnabled(false);
            settings.setDomStorageEnabled(false);
            settings.setAllowFileAccess(false);
            settings.setAllowContentAccess(false);
            settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
            settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
            settings.setSupportMultipleWindows(false);
            settings.setBlockNetworkImage(true);
            CookieManager.getInstance().setAcceptCookie(false);
            CookieManager.getInstance().setAcceptThirdPartyCookies(view, false);
            view.setDownloadListener((url, ua, disposition, type, length) ->
                    fail(view, "Download blocked"));
            view.setWebViewClient(new WebViewClient() {
                // The initial loadUrl is initiated by the app; other navigations are blocked.
                @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) {
                    if (request.isForMainFrame()) fail(v, "Additional navigation or redirect blocked");
                    return true;
                }

                @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest request) {
                    if (request.isForMainFrame() && "GET".equals(request.getMethod())
                            && !request.isRedirect() && LabUrlPolicy.matches(endpoint, request.getUrl().toString()))
                        return null; // Default WebView TLS and network stack.
                    if (request.isForMainFrame()) v.post(() -> fail(v, "Unexpected main-frame request blocked"));
                    return blocked();
                }

                @Override public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError error) {
                    handler.cancel(); // Never proceed past certificate errors.
                    fail(v, "SSL error (primary=" + error.getPrimaryError() + ")");
                }
                @Override public void onReceivedError(WebView v, WebResourceRequest request, WebResourceError error) {
                    if (request.isForMainFrame())
                        fail(v, "Network error " + error.getErrorCode() + ": " + error.getDescription());
                }
                @Override public void onReceivedHttpError(WebView v, WebResourceRequest request, WebResourceResponse response) {
                    if (request.isForMainFrame())
                        fail(v, "HTTP status=" + response.getStatusCode());
                }
                @Override public void onReceivedHttpAuthRequest(WebView v, HttpAuthHandler handler, String host, String realm) {
                    handler.cancel();
                    fail(v, "HTTP authentication not allowed");
                }
                @Override public void onReceivedClientCertRequest(WebView v, ClientCertRequest request) {
                    request.cancel();
                    fail(v, "Client authentication not allowed");
                }
                @Override public void onPageFinished(WebView v, String url) {
                    if (!active(v)) return;
                    if (!LabUrlPolicy.matches(endpoint, url)) {
                        fail(v, "Unexpected final page");
                        return;
                    }
                    SslCertificate certificate = v.getCertificate();
                    X509Certificate leaf = certificate == null ? null : certificate.getX509Certificate();
                    if (leaf == null) {
                        fail(v, "No authenticated HTTPS leaf certificate available");
                        return;
                    }
                    finished = true;
                    log("WEBVIEW PAGE FINISHED; no main-frame error reported");
                    try {
                        StringBuilder result = new StringBuilder();
                        byte[] digest = MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded());
                        StringBuilder hex = new StringBuilder();
                        for (byte b : digest) hex.append(String.format(Locale.ROOT,"%02X",b & 255));
                        result.append("Peer subject: ").append(leaf.getSubjectX500Principal())
                                .append("\nPeer issuer: ").append(leaf.getIssuerX500Principal())
                                .append("\nPeer SHA256: ").append(hex).append('\n');
                        SctInspector.appendReport(result, leaf);
                        log(result.toString());
                    } catch (Exception e) {
                        log("Leaf inspection unavailable: " + e.getClass().getSimpleName());
                    }
                    log("WebView exposes no verified issuer chain or successful HTTP status here.");
                    log("Inspect the visible lab page and Charles response for the HTTP status and proxy route.");
                    load.setEnabled(true);
                }
                @Override public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail detail) {
                    if (v == web) {
                        finished = true;
                        log("WEBVIEW FAILED: renderer stopped");
                        // A dead WebView cannot be reused or asked to stop loading.
                        web = null;
                        panel.removeView(v);
                        v.destroy();
                        load.setEnabled(true);
                    }
                    return true;
                }
            });

            finished = false;
            load.setEnabled(false);
            panel.addView(view, new FrameLayout.LayoutParams(-1,-1));
            view.loadUrl(endpoint.toASCIIString());
            view.postDelayed(() -> fail(view, "Timeout (30s)"), 30000);
        } catch (RuntimeException e) {
            log("WEBVIEW FAILED: " + e.getClass().getSimpleName());
            disposeWeb();
            load.setEnabled(true);
        }
    }

    private static WebResourceResponse blocked() {
        return new WebResourceResponse("text/plain", "UTF-8", 403, "Blocked",
                Map.of("Cache-Control", "no-store"),
                new ByteArrayInputStream("Blocked by lab policy".getBytes(StandardCharsets.UTF_8)));
    }
    @Override protected void onDestroy() {
        disposeWeb();
        super.onDestroy();
    }
}
