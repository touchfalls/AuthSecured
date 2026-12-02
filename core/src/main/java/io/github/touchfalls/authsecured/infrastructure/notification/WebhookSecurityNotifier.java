package io.github.touchfalls.authsecured.infrastructure.notification;

import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.SecurityNotifier;
import org.json.JSONException;
import org.json.JSONObject;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/** Optional Discord and Telegram alert transport with per-player anti-spam cooldown. */
public final class WebhookSecurityNotifier implements SecurityNotifier, AutoCloseable {

    private static final int MAX_COOLDOWN_ENTRIES = 10_000;
    private static final int REQUEST_TIMEOUT_SECONDS = 10;
    private static final long TEST_INTERVAL_NANOS = Duration.ofSeconds(10).toNanos();
    private static final String TEST_MESSAGE = "AuthSecured: test notification";

    public enum Channel {
        DISCORD("Discord"), TELEGRAM("Telegram");

        private final String label;

        Channel(String label) { this.label = label; }
        public String label() { return label; }
    }

    public enum Status {
        DISABLED, MISSING, INVALID, READY, SENT, HTTP_ERROR, API_ERROR, CONNECTION_ERROR, RATE_LIMITED
    }

    public record Result(Channel channel, Status status, int httpStatus) { }

    private record Destination(Status status, URI endpoint) {
        private Destination(Status status) { this(status, null); }
    }

    private final boolean enabled;
    private final HttpClient client;
    private final Destination discord;
    private final Destination telegram;
    private final String telegramChatId;
    private final long cooldownSeconds;
    private final PlatformLogger logger;
    private final Map<String, Instant> lastNotification = new ConcurrentHashMap<>();
    private long lastTest = System.nanoTime() - TEST_INTERVAL_NANOS;

    public WebhookSecurityNotifier(boolean enabled, boolean discordEnabled, String discordWebhookUrl,
                                   boolean telegramEnabled, String telegramBotToken, String telegramChatId,
                                   long cooldownSeconds, PlatformLogger logger) {
        this(enabled, discordEnabled, discordWebhookUrl, telegramEnabled, telegramBotToken, telegramChatId,
                cooldownSeconds, logger, null);
    }

    WebhookSecurityNotifier(boolean enabled, boolean discordEnabled, String discordWebhookUrl,
                            boolean telegramEnabled, String telegramBotToken, String telegramChatId,
                            long cooldownSeconds, PlatformLogger logger, HttpClient client) {
        this.enabled = enabled;
        this.telegramChatId = safe(telegramChatId);
        this.discord = discordDestination(enabled && discordEnabled, safe(discordWebhookUrl));
        this.telegram = telegramDestination(enabled && telegramEnabled, safe(telegramBotToken), this.telegramChatId);
        this.cooldownSeconds = Math.max(10, cooldownSeconds);
        this.logger = logger;
        this.client = discord.status() == Status.READY || telegram.status() == Status.READY
                ? (client != null ? client : HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build())
                : null;
        if (discord.status() == Status.INVALID) {
            logger.warning("Discord webhook URL is invalid; Discord alerts are disabled.");
        }
        if (telegram.status() == Status.INVALID) {
            logger.warning("Telegram bot token or chat ID is invalid; Telegram alerts are disabled.");
        }
    }

    public boolean isEnabled() { return enabled; }

    public Status status(Channel channel) { return destination(channel).status(); }

    public CompletableFuture<List<Result>> test(List<Channel> channels) {
        boolean throttled = channels.stream().anyMatch(channel -> status(channel) == Status.READY) && !reserveTest();
        List<CompletableFuture<Result>> deliveries = channels.stream().map(channel -> {
            Status status = status(channel);
            if (status != Status.READY || throttled) {
                return CompletableFuture.completedFuture(new Result(channel,
                        status == Status.READY ? Status.RATE_LIMITED : status, 0));
            }
            return send(channel, TEST_MESSAGE);
        }).toList();
        return CompletableFuture.allOf(deliveries.toArray(CompletableFuture[]::new))
                .thenApply(ignored -> deliveries.stream().map(CompletableFuture::join).toList());
    }

    private synchronized boolean reserveTest() {
        long now = System.nanoTime();
        if (now - lastTest < TEST_INTERVAL_NANOS) return false;
        lastTest = now;
        return true;
    }

    @Override
    public void loginFailure(String username, String reason) {
        if (client == null) return;
        try {
            String safeUsername = sanitize(username, 16);
            String safeReason = sanitize(reason, 48);
            String key = safeUsername.toLowerCase(Locale.ROOT);
            Instant now = Instant.now();
            if (lastNotification.size() >= MAX_COOLDOWN_ENTRIES && !lastNotification.containsKey(key)) {
                lastNotification.entrySet().removeIf(entry ->
                        entry.getValue().plusSeconds(cooldownSeconds).isBefore(now));
            }
            // Evict the oldest entry rather than refusing new ones: an attacker rotating
            // through many fake names must not permanently silence alerts for real players.
            if (lastNotification.size() >= MAX_COOLDOWN_ENTRIES && !lastNotification.containsKey(key)) {
                evictOldest();
            }
            Instant previous = lastNotification.putIfAbsent(key, now);
            if (previous != null && previous.plusSeconds(cooldownSeconds).isAfter(now)) {
                return;
            }
            lastNotification.put(key, now);
            String text = "AuthSecured: login failure for " + safeUsername + " (" + safeReason + ")";
            for (Channel channel : Channel.values()) {
                if (status(channel) != Status.READY) continue;
                send(channel, text).thenAccept(result -> {
                    if (result.status() != Status.SENT) {
                        String detail = result.status() == Status.HTTP_ERROR
                                ? "HTTP " + result.httpStatus() : result.status().name();
                        logger.warning("AuthSecured " + channel.label() + " notification failed (" + detail + ").");
                    }
                });
            }
        } catch (RuntimeException exception) {
            logger.warning("AuthSecured login notification configuration is invalid.");
        }
    }

    private Destination destination(Channel channel) {
        return switch (channel) {
            case DISCORD -> discord;
            case TELEGRAM -> telegram;
        };
    }

    private CompletableFuture<Result> send(Channel channel, String text) {
        try {
            boolean isDiscord = channel == Channel.DISCORD;
            String body = isDiscord ? new JSONObject().put("content", text).toString()
                    : "chat_id=" + encode(telegramChatId) + "&text=" + encode(text);
            HttpRequest request = HttpRequest.newBuilder(destination(channel).endpoint())
                    .timeout(Duration.ofSeconds(REQUEST_TIMEOUT_SECONDS))
                    .header("Content-Type", isDiscord ? "application/json" : "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            CompletableFuture<HttpResponse<String>> delivery = client.sendAsync(request,
                    isDiscord ? HttpResponse.BodyHandlers.replacing("") : HttpResponse.BodyHandlers.ofString());
            return delivery.copy()
                    .orTimeout(REQUEST_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                    .handle((response, error) -> {
                        if (error == null) return classify(channel, response);
                        delivery.cancel(true);
                        return new Result(channel, Status.CONNECTION_ERROR, 0);
                    });
        } catch (RuntimeException exception) {
            return CompletableFuture.completedFuture(new Result(channel, Status.CONNECTION_ERROR, 0));
        }
    }

    private static Result classify(Channel channel, HttpResponse<String> response) {
        int code = response.statusCode();
        if (code < 200 || code >= 300) return new Result(channel, Status.HTTP_ERROR, code);
        boolean confirmed = channel == Channel.DISCORD ? code == 200 : telegramConfirmed(response.body());
        return new Result(channel, confirmed ? Status.SENT : Status.API_ERROR, code);
    }

    private static boolean telegramConfirmed(String body) {
        try {
            return Boolean.TRUE.equals(new JSONObject(body).opt("ok"));
        } catch (JSONException exception) {
            return false;
        }
    }

    @Override
    public void close() {
        if (client != null) client.shutdownNow();
    }

    static String sanitize(String value, int maximumLength) {
        String safeValue = value == null ? "unknown" : value.replaceAll("[^A-Za-z0-9_.:-]", "_");
        return safeValue.substring(0, Math.min(maximumLength, safeValue.length()));
    }

    private void evictOldest() {
        String oldest = null;
        Instant oldestTime = null;
        for (Map.Entry<String, Instant> entry : lastNotification.entrySet()) {
            if (oldestTime == null || entry.getValue().isBefore(oldestTime)) {
                oldestTime = entry.getValue();
                oldest = entry.getKey();
            }
        }
        if (oldest != null) lastNotification.remove(oldest);
    }

    private static String safe(String value) { return value == null ? "" : value.trim(); }
    private static Destination discordDestination(boolean enabled, String value) {
        if (!enabled) return new Destination(Status.DISABLED);
        if (value.isBlank()) return new Destination(Status.MISSING);
        try {
            URI uri = URI.create(value);
            String host = uri.getHost();
            if ("https".equalsIgnoreCase(uri.getScheme())
                    && host != null
                    && Set.of("discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com")
                    .contains(host.toLowerCase(Locale.ROOT))
                    && (uri.getPort() == -1 || uri.getPort() == 443)
                    && uri.getUserInfo() == null && uri.getFragment() == null
                    && uri.getRawPath().matches("/api/(v[0-9]+/)?webhooks/[0-9]+/[A-Za-z0-9_-]+/?")) {
                return new Destination(Status.READY, withDiscordConfirmation(uri));
            }
        } catch (IllegalArgumentException ignored) {
            // The destination may contain credentials, so keep parser errors private.
        }
        return new Destination(Status.INVALID);
    }

    private static URI withDiscordConfirmation(URI uri) {
        String query = uri.getRawQuery();
        List<String> parameters = new ArrayList<>();
        if (query != null && !query.isEmpty()) {
            for (String part : query.split("&")) {
                String key = part.split("=", 2)[0];
                if (!"wait".equalsIgnoreCase(URLDecoder.decode(key, StandardCharsets.UTF_8))) parameters.add(part);
            }
        }
        parameters.add("wait=true");
        return URI.create(uri.getScheme() + "://" + uri.getRawAuthority() + uri.getRawPath()
                + "?" + String.join("&", parameters));
    }

    private static Destination telegramDestination(boolean enabled, String token, String chatId) {
        if (!enabled) return new Destination(Status.DISABLED);
        if (token.isBlank() || chatId.isBlank()) return new Destination(Status.MISSING);
        if (!token.matches("[0-9]+:[A-Za-z0-9_-]+") || !chatId.matches("-?[0-9]+|@[A-Za-z0-9_]+")) {
            return new Destination(Status.INVALID);
        }
        return new Destination(Status.READY, URI.create("https://api.telegram.org/bot" + token + "/sendMessage"));
    }
    private static String encode(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8); }
}
