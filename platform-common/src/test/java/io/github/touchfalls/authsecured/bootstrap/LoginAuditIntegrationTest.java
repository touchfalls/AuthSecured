package io.github.touchfalls.authsecured.bootstrap;

import io.github.touchfalls.authsecured.ports.AuthPlatform;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static io.github.touchfalls.authsecured.domain.auth.AuthResult.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LoginAuditIntegrationTest {
    @TempDir Path directory;

    @Test
    void onlyValidSessionsChangeTheRememberedAddressAndEmitEvents() throws Exception {
        try (var container = start()) {
            var auth = container.getAuthService();
            var uuid = UUID.randomUUID();
            byte[] first = {1}, second = {2};
            assertEquals(SUCCESS, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), first).join());
            assertEquals(SUCCESS, auth.login(uuid, "Steve", "SafeExample42".toCharArray(), first).join());
            assertEquals(NO_SESSION, auth.restoreSession(uuid, "Steve", second).join());
            assertEquals(SUCCESS_NEW_ADDRESS, auth.login(uuid, "Steve", "SafeExample42".toCharArray(), second).join());
            assertEquals(SUCCESS_NEW_ADDRESS, auth.restoreSession(uuid, "Steve", first).join());
            assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", first).join());
            CompletableFuture.allOf(auth.revokeSavedSessions(uuid), auth.revokeSavedSessions(uuid)).join();
            assertEquals(NO_SESSION, auth.restoreSession(uuid, "Steve", second).join());

            for (int i = 0; i < 2; i++) {
                assertEquals(INVALID_PASSWORD, auth.login(uuid, "Steve", "wrong".toCharArray(), first).join());
            }
            var entries = container.getSecurityService().findRecentAuditEntries(100, "steve").join();
            assertEquals(2, entries.stream().filter(e -> "LOGIN_NEW_ADDRESS".equals(e.event())).count());
            assertEquals(1, entries.stream().filter(e -> "SESSION_REVOKED".equals(e.event())).count());
            assertEquals(1, entries.stream().filter(e -> "ACCOUNT_LOCKED".equals(e.event())).count());
        }
    }

    @Test
    void lostAuditRowIsReportedByDoctorAndDoesNotUndoRegistration() throws Exception {
        try (var container = start()) {
            try (var connection = container.getDatabaseManager().getDataSource().getConnection();
                 var statement = connection.createStatement()) {
                statement.execute("DROP TABLE security_events");
            }
            var auth = container.getAuthService();
            assertEquals(SUCCESS, auth.register(UUID.randomUUID(), "Steve", "SafeExample42".toCharArray(), new byte[]{1}).join());
            assertEquals(1, container.getSecurityService().failedWrites());
            assertTrue(new AdminOperations(container).doctor().join().stream()
                    .anyMatch(line -> line.contains("[FAIL]") && line.contains("Audit writes failed since startup: 1")));
        }
    }

    private DependencyContainer start() throws Exception {
        Files.writeString(directory.resolve("config.yml"), """
                security:
                  password:
                    argon2:
                      memory-kib: 8192
                      iterations: 1
                  rate-limit:
                    login:
                      per-account:
                        max-attempts: 2
                """);
        var platform = mock(AuthPlatform.class);
        when(platform.getDataFolder()).thenReturn(directory.toFile());
        when(platform.getLogger()).thenReturn(mock(PlatformLogger.class));
        var container = new DependencyContainer(platform);
        container.init();
        return container;
    }
}
