package io.github.touchfalls.authsecured.infrastructure.notification;

import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.SecurityNotifier;
import io.github.touchfalls.authsecured.application.SecurityService;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;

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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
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

    private final boolean failuresEnabled;
    private final boolean newAddressEnabled;
    private final HttpClient client;
    private final Destination discord;
    private final Destination telegram;
    private final String telegramChatId;
    private final long cooldownSeconds;
    private final PlatformLogger logger;
    private final LinkedHashMap<String, Instant> lastNotification = new LinkedHashMap<>();
    private final java.util.ArrayDeque<Instant> recentAlerts = new java.util.ArrayDeque<>();
    private long lastTest = System.nanoTime() - TEST_INTERVAL_NANOS;

    public WebhookSecurityNotifier(boolean failuresEnabled, boolean newAddressEnabled,
                                   boolean discordEnabled, String discordWebhookUrl,
                                   boolean telegramEnabled, String telegramBotToken, String telegramChatId,
                                   long cooldownSeconds, PlatformLogger logger) {
        this(failuresEnabled, newAddressEnabled, discordEnabled, discordWebhookUrl, telegramEnabled, telegramBotToken, telegramChatId,
                cooldownSeconds, logger, null);
    }

    WebhookSecurityNotifier(boolean failuresEnabled, boolean newAddressEnabled,
                            boolean discordEnabled, String discordWebhookUrl,
                            boolean telegramEnabled, String telegramBotToken, String telegramChatId,
                            long cooldownSeconds, PlatformLogger logger, HttpClient client) {
        this.failuresEnabled = failuresEnabled;
        this.newAddressEnabled = newAddressEnabled;
        this.telegramChatId = safe(telegramChatId);
        this.discord = discordDestination(discordEnabled, safe(discordWebhookUrl));
        this.telegram = telegramDestination(telegramEnabled, safe(telegramBotToken), this.telegramChatId);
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

    public boolean isEnabled() { return failuresEnabled || newAddressEnabled; }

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
        if (failuresEnabled) alert(username, "login failure", " (" + sanitize(reason, 48) + ")");
    }

    @Override
    public void newAddress(String username) {
        if (newAddressEnabled) alert(username, "login from a new address", "");
    }

    private void alert(String username, String event, String detail) {
        if (client == null) return;
        try {
            String safeUsername = sanitize(username, 16);
            String key = event + ":" + safeUsername.toLowerCase(Locale.ROOT);
            if (!reserveAlert(key)) return;
            String text = "AuthSecured: " + event + " for " + safeUsername + detail;
            for (Channel channel : Channel.values()) {
                if (status(channel) != Status.READY) continue;
                send(channel, text).thenAccept(result -> {
                    if (result.status() != Status.SENT) {
                        String failure = result.status() == Status.HTTP_ERROR
                                ? "HTTP " + result.httpStatus() : result.status().name();
                        logger.warning("AuthSecured " + channel.label() + " notification failed (" + failure + ").");
                    }
                });
            }
        } catch (RuntimeException exception) {
            logger.warning("AuthSecured login notification configuration is invalid.");
        }
    }

    private synchronized boolean reserveAlert(String key) {
        Instant now = Instant.now();
        Instant previous = lastNotification.get(key);
        if (previous != null && previous.plusSeconds(cooldownSeconds).isAfter(now)) {
            return false;
        }
        while (!recentAlerts.isEmpty() && !recentAlerts.getFirst().plusSeconds(10).isAfter(now)) {
            recentAlerts.removeFirst();
        }
        if (recentAlerts.size() >= 10) return false;
        recentAlerts.addLast(now);
        lastNotification.putLast(key, now);
        if (lastNotification.size() > MAX_COOLDOWN_ENTRIES) lastNotification.pollFirstEntry();
        return true;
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
            String body = isDiscord ? ("{\"content\":" + SecurityService.quoteJson(text) + "}")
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
            if (body == null || !body.stripLeading().startsWith("{")) return false;
            Object response = new Yaml(new SafeConstructor(new LoaderOptions())).load(body);
            return response instanceof java.util.Map<?, ?> fields && Boolean.TRUE.equals(fields.get("ok"));
        } catch (YAMLException exception) {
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
