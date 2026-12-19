package com.example.tlsdiagnostic;

import java.net.URI;
import java.util.Locale;

/** Limits the diagnostic to a single user-entered HTTPS endpoint. */
final class LabUrlPolicy {
    private LabUrlPolicy() {}

    static URI parse(String raw) {
        URI uri = URI.create(raw.trim()).normalize();
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                || uri.getRawUserInfo() != null || uri.getRawQuery() != null
                || uri.getRawFragment() != null || uri.getPort() == 0 || uri.getPort() > 65535)
            throw new IllegalArgumentException("HTTPS de laboratorio sin query, fragmento ni credenciales");
        return URI.create(uri.toASCIIString());
    }

    private static int port(URI uri) { return uri.getPort() == -1 ? 443 : uri.getPort(); }
    private static String path(URI uri) {
        String p = uri.getRawPath();
        return p == null || p.isEmpty() ? "/" : p;
    }

    static boolean matches(URI expected, String actual) {
        try {
            URI other = parse(actual);
            return expected.getHost().toLowerCase(Locale.ROOT).equals(other.getHost().toLowerCase(Locale.ROOT))
                    && port(expected) == port(other) && path(expected).equals(path(other));
        } catch (RuntimeException e) {
            return false;
        }
    }
}
