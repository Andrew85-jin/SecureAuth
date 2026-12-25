package service;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;

public final class PwnedPasswordsClient {

    private static final String DEFAULT_URL = "https://api.pwnedpasswords.com/range/";
    private static final String USER_AGENT = "SecureAuth-Lab3/1.0 (educational)";

    private final String rangeUrl = System.getProperty("hibp.url", DEFAULT_URL);
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    public int count(char[] password) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("пароль не може бути порожнім");
        }

        String sha1 = sha1Hex(password);
        String prefix = sha1.substring(0, 5);
        String suffix = sha1.substring(5);

        String body = fetch(prefix);

        int best = 0;
        for (String raw : body.split("\n")) {
            String line = raw.strip();
            int colon = line.indexOf(':');
            if (colon <= 0) continue;

            String candidate = line.substring(0, colon);
            if (!candidate.equalsIgnoreCase(suffix)) continue;

            try {
                best = Math.max(best, Integer.parseInt(line.substring(colon + 1).strip()));
            } catch (NumberFormatException ignored) {

            }
        }
        return best;
    }

    private String fetch(String prefix) {
        HttpRequest request = HttpRequest.newBuilder(URI.create(rangeUrl + prefix))
                .header("Add-Padding", "true")
                .header("User-Agent", USER_AGENT)
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build();

        try {
            HttpResponse<String> response = http.send(request,
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));

            if (response.statusCode() != 200) {
                throw new IllegalStateException("HIBP повернув HTTP " + response.statusCode());
            }
            return response.body();

        } catch (IOException e) {
            String reason = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            throw new IllegalStateException("HIBP недоступний: " + reason, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("перевірку HIBP перервано", e);
        }
    }

    private static String sha1Hex(char[] password) {
        byte[] bytes = utf8(password);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-1").digest(bytes);
            return HexFormat.of().withUpperCase().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 недоступний", e);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static byte[] utf8(char[] password) {
        ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        return bytes;
    }
}
