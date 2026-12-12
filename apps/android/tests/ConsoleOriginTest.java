package org.nestlink.client;

public final class ConsoleOriginTest {
    public static void main(String[] args) {
        ConsoleOrigin server = new ConsoleOrigin(" https://Example.org:443/ ");
        if (!server.permits("https://example.org/tunnels?x=1#details")
                || !new ConsoleOrigin("https://example.org:8443").permits("https://example.org:8443/")) {
            throw new AssertionError("Legitimate console links refused");
        }
        for (String link : new String[] {"http://example.org", "https://example.org.evil.test",
                "https://evil@example.org", "https://example.org:443@evil.test", "https://example.org:444/",
                "https://example.org\\@evil.test", "file:///tmp/app.html", "content://example.org", "javascript:void(0)"}) {
            if (server.permits(link)) throw new AssertionError(link);
        }
        for (String origin : new String[] {"", "example.org", "http://example.org", "https://example.org:0",
                "https://example.org:65536", "https://example.org:abc", "https://example.org/tunnels",
                "https://example.org/?x=1", "https://example.org/#invite", "https://user:pass@example.org"}) {
            try {
                new ConsoleOrigin(origin);
                throw new AssertionError(origin);
            } catch (IllegalArgumentException expected) { /* expected */ }
        }
    }
}
