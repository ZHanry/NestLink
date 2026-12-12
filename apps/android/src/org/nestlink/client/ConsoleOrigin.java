package org.nestlink.client;

import java.net.URI;
import java.util.Locale;

/** Only the server typed by the owner can navigate the authenticated WebView. */
final class ConsoleOrigin {
    final String url;

    ConsoleOrigin(String text) {
        URI uri = URI.create(text.trim());
        if (uri.getRawQuery() != null || uri.getRawFragment() != null
                || !("".equals(uri.getRawPath()) || "/".equals(uri.getRawPath()))) {
            throw new IllegalArgumentException("Expected an origin, not a link");
        }
        url = origin(uri);
    }

    private static String origin(URI uri) {
        int port = uri.getPort();
        String host = uri.getHost();
        if (!"https".equalsIgnoreCase(uri.getScheme()) || host == null
                || uri.getRawUserInfo() != null || port == 0 || port > 65535
                || host.contains("%") || uri.getRawAuthority().endsWith(":")) {
            throw new IllegalArgumentException("Invalid HTTPS console");
        }
        return "https://" + host.toLowerCase(Locale.ROOT) + (port == -1 || port == 443 ? "" : ":" + port);
    }

    boolean permits(String destination) {
        try {
            return url.equals(origin(URI.create(destination)));
        } catch (IllegalArgumentException badUrl) {
            return false;
        }
    }
}
