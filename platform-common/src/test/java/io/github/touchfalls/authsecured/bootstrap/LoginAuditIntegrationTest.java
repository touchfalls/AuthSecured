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
            assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", first).join());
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
    void adminReloadAndTimeoutChangesAreAudited() throws Exception {
        try (var container = start()) {
            var operations = new AdminOperations(container);
            var actor = UUID.randomUUID();
            assertTrue(operations.reload(actor));
            operations.setSessionTimeoutSeconds(300, actor);
            assertEquals(300L, operations.getSessionTimeoutSeconds());

            var payloads = new java.util.ArrayList<String>();
            long deadline = System.currentTimeMillis() + 2_000L;
            while (payloads.size() < 2 && System.currentTimeMillis() < deadline) {
                payloads.clear();
                try (var connection = container.getDatabaseManager().getDataSource().getConnection();
                     var statement = connection.createStatement();
                     var rows = statement.executeQuery(
                             "SELECT metadata FROM security_events WHERE event_type = 'ADMIN_ACTION' ORDER BY created_at, id")) {
                    while (rows.next()) payloads.add(rows.getString(1));
                }
                if (payloads.size() < 2) Thread.sleep(10);
            }
            assertEquals(java.util.List.of(
                    "{\"actor\":\"" + actor + "\",\"operation\":\"reload\",\"result\":true}",
                    "{\"actor\":\"" + actor + "\",\"operation\":\"settimeout\",\"result\":300}"), payloads);
            assertEquals(0, container.getSecurityService().failedWrites());
        }
    }

    @Test
    void importedEasyAuthAccountCanLogInImmediately() throws Exception {
        try (var container = start()) {
            Path easyAuthDb = directory.resolve("easyauth.db");
            String hash = new io.github.touchfalls.authsecured.infrastructure.security.Argon2PasswordHasher(
                    8192, 1, 1, 32, 16).hash("SafeExample42".toCharArray());
            UUID uuid = UUID.randomUUID();
            UUID original = UUID.randomUUID();
            try (var connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + easyAuthDb);
                 var statement = connection.createStatement()) {
                statement.execute("CREATE TABLE easyauth (username TEXT UNIQUE NOT NULL, uuid TEXT NULL, data TEXT NOT NULL)");
                statement.execute("INSERT INTO easyauth (username, uuid, data) VALUES ('Migrated', '" + original
                        + "', '{\"forced_uuid\":\"" + uuid + "\",\"password\":\"" + hash + "\"}')");
            }
            var operations = new AdminOperations(container);
            // In-game players and RCON cannot import files from disk.
            var blocked = operations.importEasyAuth(easyAuthDb.toString(), false).join();
            assertTrue(blocked.getFirst().contains("server console"), blocked.toString());

            // Files outside the server directory (and data folder) are rejected before opening SQLite.
            Path outside = Files.createTempFile("authsecured-outside-", ".db");
            try {
                var rejected = operations.importEasyAuth(outside.toString(), true).join();
                assertTrue(rejected.getFirst().contains("failed"), rejected.toString());
            } finally {
                Files.deleteIfExists(outside);
            }

            var lines = operations.importEasyAuth(easyAuthDb.toString(), true).join();
            assertEquals(5, lines.size(), lines.toString());
            assertTrue(lines.getFirst().contains("1 imported"), lines.toString());
            assertTrue(lines.stream().anyMatch(line -> line.contains("2FA") && line.contains("UUID")), lines.toString());
            assertTrue(lines.stream().anyMatch(line -> line.contains("/authadmin doctor")), lines.toString());
            assertFalse(lines.stream().anyMatch(line -> line.contains("/2fa ")));
            assertEquals(INVALID_PASSWORD, container.getAuthService()
                    .login(original, "Migrated", "SafeExample42".toCharArray(), new byte[]{2}).join());
            assertEquals(ALREADY_REGISTERED, container.getAuthService()
                    .register(original, "Migrated", "SafeExample42".toCharArray(), new byte[]{2}).join());
            assertEquals(SUCCESS, container.getAuthService()
                    .login(uuid, "Migrated", "SafeExample42".toCharArray(), new byte[]{1}).join());
        }
    }

    @Test
    void sessionRestorePreservesFailedLoginAttemptsAndAccountLock() throws Exception {
        try (var container = start()) {
            var auth = container.getAuthService();
            var uuid = UUID.randomUUID();
            byte[] ip = {1};
            assertEquals(SUCCESS, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            assertEquals(SUCCESS, auth.login(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            assertEquals(INVALID_PASSWORD, auth.login(uuid, "Steve", "wrong".toCharArray(), ip).join());

            // Session restore must never reset brute-force counters without verifying the password.
            assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", ip).join());
            var afterPasswordLogin = auth.loginWithDetails(uuid, "Steve", "SafeExample42".toCharArray(), ip).join();
            assertEquals(SUCCESS, afterPasswordLogin.result());
            assertEquals(1, afterPasswordLogin.failedAttempts());

            // Trigger timed lock (max-attempts=2) and verify session restore does not unlock the account.
            assertEquals(INVALID_PASSWORD, auth.login(uuid, "Steve", "wrong".toCharArray(), ip).join());
            assertEquals(INVALID_PASSWORD, auth.login(uuid, "Steve", "wrong".toCharArray(), ip).join());
            assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", ip).join());
            var locked = container.getAccountRepository().findByUuid(uuid).join().orElseThrow();
            assertEquals(2, locked.getFailedLoginAttempts());
            assertTrue(locked.isLocked(java.time.Instant.now()));
        }
    }

    @Test
    void adminInfoReportsAccountDetailsWithoutLeakingSecrets() throws Exception {
        try (var container = start()) {
            var auth = container.getAuthService();
            var uuid = UUID.randomUUID();
            byte[] ip = {1};
            assertEquals(SUCCESS, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            assertEquals(SUCCESS, auth.login(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            assertEquals(INVALID_PASSWORD, auth.login(uuid, "Steve", "wrong".toCharArray(), ip).join());

            var operations = new AdminOperations(container);
            var missing = operations.info("Nobody").join();
            assertEquals(1, missing.size());
            assertTrue(missing.getFirst().contains("not found"), missing.toString());

            var lines = operations.info("steve").join();
            String joined = String.join("\n", lines);
            assertTrue(joined.contains("Steve"), joined);
            assertTrue(joined.contains("offline"), joined);
            assertTrue(joined.contains("disabled"), joined);
            assertTrue(joined.contains("Active sessions: §f2"), joined);
            assertTrue(joined.contains("Lock: §fnone"), joined);
            assertTrue(joined.contains("Failed login attempts: §f1"), joined);
            assertFalse(joined.contains("SafeExample42"), joined);
            assertFalse(joined.contains("$argon2"), joined);

            // Second wrong attempt triggers timed lock (max-attempts=2 in test config).
            assertEquals(INVALID_PASSWORD, auth.login(uuid, "Steve", "wrong".toCharArray(), ip).join());
            String locked = String.join("\n", operations.info("Steve").join());
            assertTrue(locked.contains("Lock: §funtil "), locked);

            // Online status + enabled 2FA (reads from restriction adapter, never touching platform.isPlayerOnline off-thread).
            assertTrue(auth.unlockAccount("Steve", null).join());
            var twoFactor = auth.getTwoFactorService();
            var setup = twoFactor.beginSetup(uuid).join();
            byte[] secret = decodeBase32(setup.secret());
            String totpCode = io.github.touchfalls.authsecured.infrastructure.security.TotpService.codeAt(
                    secret, io.github.touchfalls.authsecured.infrastructure.security.TotpService.stepAt(System.currentTimeMillis()));
            assertEquals(io.github.touchfalls.authsecured.application.TwoFactorService.Status.OK,
                    twoFactor.confirmSetup(uuid, totpCode, ip).join().status());
            var restrictions = mock(io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter.class);
            when(restrictions.findOnlineAuthState(uuid))
                    .thenReturn(java.util.Optional.of(io.github.touchfalls.authsecured.domain.auth.AuthState.AUTHENTICATED));
            when(container.getPlatform().getRestrictionAdapter()).thenReturn(restrictions);

            String onlineInfo = String.join("\n", operations.info("Steve").join());
            assertTrue(onlineInfo.contains("online (authenticated)"), onlineInfo);
            assertTrue(onlineInfo.contains("enabled (8 backup codes)"), onlineInfo);
            verify(container.getPlatform(), never()).isPlayerOnline(any());
        }
    }

    private static byte[] decodeBase32(String base32) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        int buffer = 0, bits = 0;
        for (int i = 0; i < base32.length(); i++) {
            int val = alphabet.indexOf(base32.charAt(i));
            buffer = (buffer << 5) | val;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.write((buffer >> bits) & 0xFF);
            }
        }
        return out.toByteArray();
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

    @Test
    void temporaryPasswordRequiresChangeBeforeANewSessionCanBeRestored() throws Exception {
        try (var container = start()) {
            var auth = container.getAuthService();
            UUID uuid = UUID.randomUUID();
            byte[] home = {1}, current = {2};
            assertEquals(SUCCESS, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), home).join());
            var reset = auth.issueTemporaryPassword("Steve", 16, 600, null).join();
            try {
                assertEquals(NO_SESSION, auth.restoreSession(uuid, "Steve", home).join());
                assertEquals(PASSWORD_CHANGE_REQUIRED, auth.login(uuid, "Steve", reset.copyPassword(), current).join());
                assertEquals(NO_SESSION, auth.restoreSession(uuid, "Steve", current).join());
                assertEquals(SUCCESS, auth.changePassword(uuid, "Steve", reset.copyPassword(),
                        "NewExample43".toCharArray(), current).join());
                assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", current).join());
                assertEquals(NO_SESSION, auth.restoreSession(uuid, "Steve", home).join());
                var events = container.getSecurityService().findRecentAuditEntries(100, "steve").join();
                assertFalse(events.stream().anyMatch(e -> "TWO_FACTOR_DISABLED".equals(e.event())));
                assertEquals(1, events.stream().filter(e -> "LOGIN_NEW_ADDRESS".equals(e.event())).count());
            } finally {
                reset.destroy();
            }
        }
    }
}
