package io.github.touchfalls.authsecured.infrastructure.notification;

import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Result;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Status;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;

import static io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Channel.DISCORD;
import static io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Channel.TELEGRAM;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.*;

class WebhookSecurityNotifierTest {

    private static final String WEBHOOK = "https://discord.com/api/webhooks/1/webhook-secret";
    private static final String TOKEN = "123:telegram-secret";
    private static final String CHAT = "@test_channel";

    private static final PlatformLogger LOGGER = new PlatformLogger() {
        @Override public void info(String message) { }
        @Override public void warning(String message) { }
        @Override public void severe(String message) { }
        @Override public void severe(String message, Throwable throwable) { }
    };

    @Test
    void sanitizesUntrustedNotificationFields() {
        assertEquals("Bad_Name_newline", WebhookSecurityNotifier.sanitize("Bad Name\nnewline", 32));
        assertEquals("INVALID_", WebhookSecurityNotifier.sanitize("INVALID<script>", 8));
    }

    @Test
    void invalidWebhookCannotBreakAuthenticationFlow() {
        WebhookSecurityNotifier notifier = new WebhookSecurityNotifier(
                true, false, true, "not a valid URI", false, "", "", 10, LOGGER);

        assertDoesNotThrow(() -> notifier.loginFailure("Player", "INVALID_PASSWORD"));
    }

    @Test
    void rejectsNonDiscordHostsAndNonHttpsSchemes() {
        PlatformLogger logger = mock(PlatformLogger.class);
        WebhookSecurityNotifier first = new WebhookSecurityNotifier(
                true, false, true, "http://discord.com/api/webhooks/1/token", false, "", "", 10, logger);
        WebhookSecurityNotifier second = new WebhookSecurityNotifier(
                true, false, true, "https://evil.example/api/webhooks/1/token", false, "", "", 10, logger);
        assertDoesNotThrow(() -> first.loginFailure("Player", "INVALID_PASSWORD"));
        assertDoesNotThrow(() -> second.loginFailure("Player", "INVALID_PASSWORD"));
        verify(logger, times(2)).warning(contains("Discord webhook URL is invalid"));
    }

    @Test
    void testMessagesUseTheSameDestinationAndTransportAsLoginAlerts() {
        HttpClient client = mock(HttpClient.class);
        CompletableFuture<HttpResponse<String>> discordResponse = new CompletableFuture<>();
        when(client.sendAsync(any(), any())).thenAnswer(call -> {
            HttpRequest request = call.getArgument(0);
            return request.uri().getHost().equals("discord.com") ? discordResponse
                    : response(200, "{\"ok\":true}");
        });
        String webhook = WEBHOOK + "?wait=false&thread_id=13&x=%2F&%77ait=false";
        WebhookSecurityNotifier notifier = notifier(webhook, TOKEN, client, LOGGER);

        CompletableFuture<List<Result>> test = notifier.test(List.of(DISCORD, TELEGRAM));
        verify(client, times(2)).sendAsync(any(), any());
        assertFalse(test.isDone());
        discordResponse.complete(response(200, "").join());
        assertEquals(List.of(new Result(DISCORD, Status.SENT, 200), new Result(TELEGRAM, Status.SENT, 200)),
                test.join());
        assertEquals(List.of(new Result(TELEGRAM, Status.RATE_LIMITED, 0)), notifier.test(List.of(TELEGRAM)).join());

        notifier.loginFailure("TestPlayer", "INVALID_PASSWORD");
        notifier.loginFailure("testplayer", "INVALID_PASSWORD");
        ArgumentCaptor<HttpRequest> requests = ArgumentCaptor.forClass(HttpRequest.class);
        verify(client, times(4)).sendAsync(requests.capture(), any());
        List<HttpRequest> sent = requests.getAllValues();
        HttpRequest discord = sent.get(0);
        assertEquals("thread_id=13&x=%2F&wait=true", discord.uri().getRawQuery());
        assertEquals("POST", discord.method());
        assertEquals(Duration.ofSeconds(10), discord.timeout().orElseThrow());
        assertEquals("application/json", discord.headers().firstValue("Content-Type").orElseThrow());
        assertEquals("{\"content\":\"AuthSecured: test notification\"}", body(discord));
        HttpRequest telegram = sent.get(1);
        assertEquals("https://api.telegram.org/bot" + TOKEN + "/sendMessage", telegram.uri().toString());
        assertEquals("application/x-www-form-urlencoded", telegram.headers().firstValue("Content-Type").orElseThrow());
        assertEquals("chat_id=%40test_channel&text=AuthSecured%3A+test+notification", body(telegram));
        assertEquals(discord.uri(), sent.get(2).uri());
        assertEquals(telegram.uri(), sent.get(3).uri());
        assertTrue(body(sent.get(2)).contains("login failure for TestPlayer"));
        assertTrue(body(sent.get(3)).contains("login+failure+for+TestPlayer"));
    }

    @Test
    void newAddressAlertsAreOptInAndHaveAnIndependentCooldown() {
        HttpClient client = mock(HttpClient.class);
        when(client.sendAsync(any(), any())).thenAnswer(call -> response(200, "{\"ok\":true}"));
        notifier(WEBHOOK, TOKEN, client, LOGGER).newAddress("Player");
        verifyNoInteractions(client);
        var both = new WebhookSecurityNotifier(true, true, true, WEBHOOK, true, TOKEN, CHAT, 300, LOGGER, client);
        both.loginFailure("Player", "INVALID_PASSWORD");
        both.newAddress("Player");
        both.newAddress("player");
        ArgumentCaptor<HttpRequest> requests = ArgumentCaptor.forClass(HttpRequest.class);
        verify(client, times(4)).sendAsync(requests.capture(), any());
        assertEquals("{\"content\":\"AuthSecured: login from a new address for Player\"}",
                body(requests.getAllValues().get(2)));
        assertEquals("chat_id=%40test_channel&text=AuthSecured%3A+login+from+a+new+address+for+Player",
                body(requests.getAllValues().get(3)));
        var addressOnly = new WebhookSecurityNotifier(false, true, true, WEBHOOK, false, "", "", 300, LOGGER, client);
        addressOnly.loginFailure("Player", "INVALID_PASSWORD");
        addressOnly.newAddress("Player");
        verify(client, times(5)).sendAsync(any(), any());
    }

    @Test
    void distinguishesInvalidMissingAndDisabledChannelsWithoutSending() {
        HttpClient client = mock(HttpClient.class);
        WebhookSecurityNotifier invalid = notifier("https://discord.com/api/webhooks/1", "", client, LOGGER);
        assertEquals(List.of(new Result(DISCORD, Status.INVALID, 0), new Result(TELEGRAM, Status.MISSING, 0)),
                invalid.test(List.of(DISCORD, TELEGRAM)).join());
        WebhookSecurityNotifier disabled = new WebhookSecurityNotifier(true, false, false, WEBHOOK, false, TOKEN, CHAT,
                300, LOGGER, client);
        assertEquals(List.of(new Result(DISCORD, Status.DISABLED, 0), new Result(TELEGRAM, Status.DISABLED, 0)),
                disabled.test(List.of(DISCORD, TELEGRAM)).join());
        verifyNoInteractions(client);
    }

    @Test
    void enabledChannelsCanBeTestedBeforeLiveAlertsAreEnabled() {
        HttpClient client = mock(HttpClient.class);
        when(client.sendAsync(any(), any())).thenAnswer(call -> response(200, "{\"ok\":true}"));
        WebhookSecurityNotifier notifier = new WebhookSecurityNotifier(false, false, true, WEBHOOK, true, TOKEN, CHAT,
                300, LOGGER, client);
        notifier.loginFailure("Player", "INVALID_PASSWORD");
        notifier.newAddress("Player");
        verifyNoInteractions(client);
        assertEquals(List.of(new Result(DISCORD, Status.SENT, 200), new Result(TELEGRAM, Status.SENT, 200)),
                notifier.test(List.of(DISCORD, TELEGRAM)).join());
        verify(client, times(2)).sendAsync(any(), any());
    }

    @Test
    void malformedTelegramTokenDoesNotPreventDiscordFromSending() {
        HttpClient client = mock(HttpClient.class);
        when(client.sendAsync(any(), any())).thenAnswer(call -> response(200, ""));
        WebhookSecurityNotifier notifier = notifier(WEBHOOK, "123:broken/token", client, LOGGER);
        assertEquals(List.of(new Result(DISCORD, Status.SENT, 200), new Result(TELEGRAM, Status.INVALID, 0)),
                notifier.test(List.of(DISCORD, TELEGRAM)).join());
        verify(client).sendAsync(any(), any());
    }

    @Test
    void reportsProviderRejectionAndTimeoutWithoutExposingCredentials() {
        HttpClient client = mock(HttpClient.class);
        when(client.sendAsync(any(), any())).thenAnswer(call -> {
            HttpRequest request = call.getArgument(0);
            return request.uri().getHost().equals("discord.com") ? response(429, WEBHOOK)
                    : CompletableFuture.failedFuture(new HttpTimeoutException(TOKEN));
        });
        PlatformLogger logger = mock(PlatformLogger.class);
        WebhookSecurityNotifier notifier = notifier(WEBHOOK, TOKEN, client, logger);
        assertEquals(List.of(new Result(DISCORD, Status.HTTP_ERROR, 429), new Result(TELEGRAM, Status.CONNECTION_ERROR, 0)),
                notifier.test(List.of(DISCORD, TELEGRAM)).join());
        notifier.loginFailure("Player", "INVALID_PASSWORD");
        verify(logger).warning("AuthSecured Discord notification failed (HTTP 429).");
        verify(logger).warning("AuthSecured Telegram notification failed (CONNECTION_ERROR).");
        verifyNoMoreInteractions(logger);
    }

    @Test
    void requiresProviderConfirmationEvenWithSuccessfulHttpStatus() {
        HttpClient client = mock(HttpClient.class);
        when(client.sendAsync(any(), any())).thenAnswer(call -> {
            HttpRequest request = call.getArgument(0);
            return request.uri().getHost().equals("discord.com") ? response(204, "")
                    : response(200, "{\"ok\":false,\"description\":\"secret\"}");
        });
        assertEquals(List.of(new Result(DISCORD, Status.API_ERROR, 204), new Result(TELEGRAM, Status.API_ERROR, 200)),
                notifier(WEBHOOK, TOKEN, client, LOGGER).test(List.of(DISCORD, TELEGRAM)).join());
    }

    @Test
    void floodingWithFakeNamesEvictsTheOldestEntryInsteadOfSilencingNewOnes() throws Exception {
        HttpClient client = mock(HttpClient.class);
        when(client.sendAsync(any(), any())).thenAnswer(call -> response(200, ""));
        WebhookSecurityNotifier notifier = notifier(WEBHOOK, "", client, LOGGER);
        java.lang.reflect.Field field = WebhookSecurityNotifier.class.getDeclaredField("lastNotification");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        java.util.Map<String, ?> cooldowns = (java.util.Map<String, ?>) field.get(notifier);

        // Fill past capacity with distinct fake names, as an attacker rotating names would.
        for (int i = 0; i < 10_001; i++) {
            notifier.loginFailure("attacker" + i, "INVALID_PASSWORD");
        }
        assertEquals(10_000, cooldowns.size(), "the map must stay bounded");

        // A brand-new, legitimate name must still be tracked, not silently dropped.
        notifier.loginFailure("RealPlayer", "INVALID_PASSWORD");
        assertEquals(10_000, cooldowns.size());
        assertTrue(cooldowns.containsKey("login failure:realplayer"));
    }

    private static WebhookSecurityNotifier notifier(String webhook, String token, HttpClient client,
                                                    PlatformLogger logger) {
        return new WebhookSecurityNotifier(true, false, true, webhook, true, token, CHAT, 300, logger, client);
    }

    private static CompletableFuture<HttpResponse<String>> response(int status, String body) {
        @SuppressWarnings("unchecked")
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(status);
        when(response.body()).thenReturn(body);
        return CompletableFuture.completedFuture(response);
    }

    private static String body(HttpRequest request) {
        HttpResponse.BodySubscriber<String> target = HttpResponse.BodySubscribers.ofString(StandardCharsets.UTF_8);
        request.bodyPublisher().orElseThrow().subscribe(new Flow.Subscriber<ByteBuffer>() {
            @Override public void onSubscribe(Flow.Subscription subscription) { target.onSubscribe(subscription); }
            @Override public void onNext(ByteBuffer item) { target.onNext(List.of(item)); }
            @Override public void onError(Throwable error) { target.onError(error); }
            @Override public void onComplete() { target.onComplete(); }
        });
        return target.getBody().toCompletableFuture().join();
    }
}
