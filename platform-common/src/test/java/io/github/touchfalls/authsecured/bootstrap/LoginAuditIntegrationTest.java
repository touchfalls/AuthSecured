package io.github.touchfalls.authsecured.bootstrap;

import io.github.touchfalls.authsecured.application.AuthService;
import io.github.touchfalls.authsecured.application.LoginService;
import io.github.touchfalls.authsecured.application.PasswordService;
import io.github.touchfalls.authsecured.application.RateLimitService;
import io.github.touchfalls.authsecured.application.RegistrationService;
import io.github.touchfalls.authsecured.application.SecurityService;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.infrastructure.security.Argon2PasswordHasher;
import io.github.touchfalls.authsecured.ports.AuthPlatform;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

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
            var restored = auth.restoreWithDetails(uuid, "Steve", ip).join();
            assertEquals(SUCCESS, restored.result());
            assertEquals(1, restored.failedAttempts());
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

    @Test
    void delayedResetResultIsNoLongerCurrentAfterASecondResetCommits() throws Exception {
        try (var container = start()) {
            var auth = container.getAuthService();
            var uuid = UUID.randomUUID();
            assertEquals(SUCCESS, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), new byte[]{1}).join());

            var firstAudit = new CompletableFuture<Void>();
            var firstCommitted = new CompletableFuture<UUID>();
            var security = mock(SecurityService.class);
            when(security.logSecurityEvent(anyLong(), eq(SecurityEventType.TEMPORARY_PASSWORD_ISSUED), isNull(), anyString()))
                    .thenReturn(firstAudit);
            var login = mock(LoginService.class);
            when(login.clearRateLimit("steve")).thenReturn(CompletableFuture.completedFuture(null));
            var passwords = mock(PasswordService.class);
            when(passwords.hashPasswordAsync(any())).thenReturn(CompletableFuture.completedFuture("first-reset-hash"));
            var firstIssuer = new AuthService(mock(RegistrationService.class), login, passwords,
                    container.getSessionService(), security, container.getAccountRepository());

            var pending = firstIssuer.issueTemporaryPassword("Steve", 16, 600, null, firstCommitted::complete);
            assertEquals(uuid, firstCommitted.get(5, TimeUnit.SECONDS));
            assertFalse(pending.isDone());
            var newer = auth.issueTemporaryPassword("Steve", 16, 600, null).join();
            firstAudit.complete(null);
            var older = pending.join();
            try {
                assertEquals(newer.getAccountId(), older.getAccountId());
                assertTrue(newer.getPasswordChangedAt().isAfter(older.getPasswordChangedAt()));
                assertFalse(firstIssuer.isTemporaryPasswordCurrent(older).join());
                assertTrue(auth.isTemporaryPasswordCurrent(newer).join());
            } finally {
                older.destroy();
                newer.destroy();
            }
        }
    }

    @Test
    void failedRevocationRollsBackPasswordAndTwoFactorTogether() throws Exception {
        try (var container = start();
             var connection = container.getDatabaseManager().getDataSource().getConnection();
             var sql = connection.createStatement()) {
            var auth = container.getAuthService();
            var uuid = UUID.randomUUID();
            byte[] ip = {1};
            assertEquals(SUCCESS, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            var accounts = container.getAccountRepository();
            var before = accounts.findByUuid(uuid).join().orElseThrow();
            var self = assertThrows(java.util.concurrent.CompletionException.class,
                    () -> auth.issueTemporaryPassword("STEVE", 16, 600, uuid).join());
            assertInstanceOf(IllegalArgumentException.class, self.getCause());
            sql.execute("UPDATE accounts SET totp_enabled=1, totp_secret=x'0102', totp_backup_codes='dummy'");
            sql.execute("CREATE TRIGGER reject_revoke BEFORE UPDATE OF revoked_at ON sessions "
                    + "BEGIN SELECT RAISE(ABORT, 'revocation failed'); END");
            var revokedOnRollback = new java.util.concurrent.atomic.AtomicBoolean();
            assertThrows(java.util.concurrent.CompletionException.class,
                    () -> auth.issueTemporaryPassword("Steve", 16, 600, null, u -> revokedOnRollback.set(true)).join());
            assertFalse(revokedOnRollback.get(), "rolled-back transaction must never revoke local authorization");
            assertEquals(before.getPasswordHash(), accounts.findByUuid(uuid).join().orElseThrow().getPasswordHash());
            assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", ip).join());
            try (var row = sql.executeQuery("SELECT totp_enabled, totp_secret, totp_backup_codes FROM accounts")) {
                assertTrue(row.next());
                assertTrue(row.getBoolean(1));
                assertArrayEquals(new byte[]{1, 2}, row.getBytes(2));
                assertEquals("dummy", row.getString(3));
            }
            sql.execute("DROP TRIGGER reject_revoke");
            var revokedOnCommit = new java.util.concurrent.atomic.AtomicReference<UUID>();
            auth.issueTemporaryPassword("Steve", 16, 600, null, revokedOnCommit::set).join().destroy();
            assertEquals(uuid, revokedOnCommit.get(), "committed reset must revoke local authorization immediately");
            assertEquals(NO_SESSION, auth.restoreSession(uuid, "Steve", ip).join());
            try (var row = sql.executeQuery("SELECT totp_enabled, totp_secret, totp_backup_codes FROM accounts")) {
                assertTrue(row.next());
                assertFalse(row.getBoolean(1));
                assertNull(row.getBytes(2));
                assertNull(row.getString(3));
            }
            var events = container.getSecurityService().findRecentAuditEntries(100, "steve").join();
            assertEquals(1, events.stream().filter(e -> "TWO_FACTOR_DISABLED".equals(e.event())).count());
        }
    }

    @Test
    void committedAccountChangesSurviveSessionStorageFailure() throws Exception {
        try (var container = start();
             var connection = container.getDatabaseManager().getDataSource().getConnection();
             var sql = connection.createStatement()) {
            var auth = container.getAuthService();
            var uuid = UUID.randomUUID();
            byte[] ip = {1};
            sql.execute("CREATE TRIGGER reject_save BEFORE INSERT ON sessions "
                    + "BEGIN SELECT RAISE(ABORT, 'storage failed'); END");
            assertEquals(REGISTERED_LOGIN_REQUIRED, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            assertTrue(auth.isRegistered(uuid).join());
            var reset = auth.issueTemporaryPassword("Steve", 16, 600, null).join();
            try {
                assertEquals(PASSWORD_CHANGED_LOGIN_REQUIRED, auth.changePassword(uuid, "Steve", reset.copyPassword(),
                        "NewExample43".toCharArray(), ip).join());
            } finally {
                reset.destroy();
            }
            assertEquals(NO_SESSION, auth.restoreSession(uuid, "Steve", ip).join());
            sql.execute("DROP TRIGGER reject_save");
            assertEquals(SUCCESS, auth.login(uuid, "Steve", "NewExample43".toCharArray(), ip).join());
        }
    }

    @Test
    void doctorReportsActiveSettingsAndPendingTwoFactorIsNeutral() throws Exception {
        try (var container = start()) {
            var config = directory.resolve("config.yml");
            Files.writeString(config, Files.readString(config).replace("8192", "65536").replace("iterations: 1", "iterations: 3"));
            assertTrue(container.reloadConfig());
            var operations = new AdminOperations(container);
            var doctor = operations.doctor().join();
            assertTrue(doctor.stream().anyMatch(line -> line.contains("Restart")), doctor.toString());
            assertTrue(doctor.stream().anyMatch(line -> line.contains("Argon2")), doctor.toString());
            container.getSecurityService().logLoginAttempt(null, new byte[]{1}, false, "TWO_FACTOR_PENDING").join();
            var audit = operations.audit(10, null).join();
            assertTrue(audit.stream().anyMatch(line -> line.contains("waiting for two-factor code")
                    && !line.contains("failure")), audit.toString());
        }
    }

    @Test
    void failedRedisCleanupLeavesNewPasswordUsableAndOldSessionRevoked() throws Exception {
        try (var container = start()) {
            var uuid = UUID.randomUUID();
            byte[] ip = {1};
            var original = container.getAuthService();
            var registered = original.registerWithDetails(uuid, "Steve", "SafeExample42".toCharArray(), ip).join();
            var sessions = container.getSessionService();
            sessions.bind(registered.session());
            var limits = mock(RateLimitService.class);
            when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
            when(limits.isAccountRateLimited("steve")).thenReturn(CompletableFuture.completedFuture(false));
            when(limits.recordSuccessfulLogin("steve")).thenReturn(
                    CompletableFuture.failedFuture(new IllegalStateException("Redis unavailable")));
            var passwords = new PasswordService(new Argon2PasswordHasher(8192, 1, 2, 32, 16), 8, 128, 2);
            try {
                var accounts = container.getAccountRepository();
                var security = container.getSecurityService();
                var login = new LoginService(accounts, passwords, limits, sessions, security, 5, 900);
                var auth = new AuthService(mock(RegistrationService.class), login, passwords, sessions, security, accounts);
                assertEquals(SUCCESS, auth.changePassword(uuid, "Steve", "SafeExample42".toCharArray(),
                        "NewExample43".toCharArray(), ip).join());
                verify(limits).recordSuccessfulLogin("steve");
                assertEquals(NO_SESSION, original.restoreSession(uuid, "Steve", ip).join());
                sessions.checkOnlineCredentials(stale -> fail("own password change logged out its caller")).join();
                assertEquals(SUCCESS, original.login(uuid, "Steve", "NewExample43".toCharArray(), ip).join());
            } finally {
                passwords.shutdown();
            }
        }
    }

    @Test
    void remoteResetAlsoInvalidatesInMemoryReconnectSession() throws Exception {
        try (var container = start()) {
            var uuid = UUID.randomUUID();
            byte[] ip = {1};
            var auth = container.getAuthService();
            assertEquals(SUCCESS, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            var accounts = container.getAccountRepository();
            var account = accounts.findByUuid(uuid).join().orElseThrow();
            var local = new io.github.touchfalls.authsecured.application.SessionService(
                    mock(io.github.touchfalls.authsecured.ports.SessionRepository.class), false, 30);
            local.createSession(account.getId(), uuid, ip, "other", account.getPasswordChangedAt()).join();
            var remote = new AuthService(mock(RegistrationService.class), mock(LoginService.class),
                    mock(PasswordService.class), local, container.getSecurityService(), accounts);
            auth.issueTemporaryPassword("Steve", 16, 600, null).join().destroy();
            assertEquals(NO_SESSION, remote.restoreSession(uuid, "Steve", ip).join());
            assertEquals(0, local.countActiveSessions(uuid).join());
        }
    }

    @Test
    void deferredLogoutBlocksOldSessionPreservesNewerSessionAndRetriesOnRecovery() throws Exception {
        try (var container = start();
             var connection = container.getDatabaseManager().getDataSource().getConnection();
             var sql = connection.createStatement()) {
            var platform = container.getPlatform();
            var restrictions = mock(io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter.class);
            var uuid = UUID.randomUUID();
            Object token = new Object();
            when(platform.getRestrictionAdapter()).thenReturn(restrictions);
            when(platform.currentConnectionToken(uuid)).thenReturn(token);
            when(platform.isPlayerOnline(uuid)).thenReturn(true);
            doAnswer(inv -> { inv.<Runnable>getArgument(1).run(); return null; })
                    .when(platform).runTaskForPlayer(eq(uuid), any());
            when(restrictions.isAuthenticated(uuid)).thenReturn(true);

            var auth = container.getAuthService();
            byte[] ip = {1};
            assertEquals(SUCCESS, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            var initial = auth.loginWithDetails(uuid, "Steve", "SafeExample42".toCharArray(), ip).join();
            assertEquals(SUCCESS, initial.result());
            container.getSessionService().bind(initial.session());

            sql.execute("CREATE TRIGGER reject_logout_revoke BEFORE UPDATE OF revoked_at ON sessions "
                    + "BEGIN SELECT RAISE(ABORT, 'db temporarily read-only'); END");

            // 1. /logout fails DB write: local auth ends, explicit deferred notice sent, old session blocked locally.
            container.getCommandExecutor().executeLogout(uuid).join();
            verify(restrictions).setPlayerUnauthenticated(uuid, null);
            verify(platform).sendMessage(eq(uuid), contains("retry"));
            assertEquals(NO_SESSION, auth.restoreSession(uuid, "Steve", ip).join());

            // 2. Player logs in again after logout request -> newer session is created strictly after cutoff.
            var newer = auth.loginWithDetails(uuid, "Steve", "SafeExample42".toCharArray(), ip).join();
            assertEquals(SUCCESS, newer.result());
            assertTrue(newer.session().getCreatedAt().isAfter(initial.session().getCreatedAt()));
            assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", ip).join());

            // 3. DB recovers and MaintenanceService retries pending revocation: old session revoked, newer preserved.
            sql.execute("DROP TRIGGER reject_logout_revoke");
            container.getMaintenanceService().runIfDue(System.currentTimeMillis() + 3_000L);
            // Wait briefly for async DB retry + audit write.
            long deadline = System.currentTimeMillis() + 2_000L;
            int activeCount = 2;
            while (activeCount > 1 && System.currentTimeMillis() < deadline) {
                activeCount = container.getSessionService().countActiveSessions(uuid).join();
                if (activeCount > 1) Thread.sleep(15);
            }
            assertEquals(1, activeCount, "old session must be revoked while newer session stays active");
            assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", ip).join());

            // 4. Repeat retry is idempotent and does not revoke the newer session.
            container.getMaintenanceService().runIfDue(System.currentTimeMillis() + 6_000L);
            assertEquals(1, container.getSessionService().countActiveSessions(uuid).join());
        }
    }

    @Test
    void unregisterByPrimaryKeyCascadesOldSessionsAndPreservesRecreatedAccount() throws Exception {
        try (var container = start()) {
            var auth = container.getAuthService();
            var accounts = container.getAccountRepository();
            var uuid = UUID.randomUUID();
            byte[] ip = {1};

            assertEquals(SUCCESS, auth.register(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            Long originalId = accounts.findByUuid(uuid).join().orElseThrow().getId();
            assertEquals(SUCCESS, auth.login(uuid, "Steve", "SafeExample42".toCharArray(), ip).join());
            assertTrue(container.getSessionService().countActiveSessions(uuid).join() >= 1);

            // Deleting original account cascades its sessions.
            assertEquals(java.util.Optional.of(uuid), auth.unregisterAccount("Steve", null).join());
            assertEquals(0, container.getSessionService().countActiveSessions(uuid).join());

            // Account is recreated with the SAME UUID and creates a new session.
            assertEquals(SUCCESS, auth.register(uuid, "Steve", "NewExample43".toCharArray(), ip).join());
            Long recreatedId = accounts.findByUuid(uuid).join().orElseThrow().getId();
            assertNotEquals(originalId, recreatedId);
            assertEquals(SUCCESS, auth.login(uuid, "Steve", "NewExample43".toCharArray(), ip).join());

            // A stale delete targeting originalId must not delete the recreated account or its sessions.
            assertFalse(accounts.delete(originalId).join());
            assertEquals(recreatedId, accounts.findByUuid(uuid).join().orElseThrow().getId());
            assertTrue(container.getSessionService().countActiveSessions(uuid).join() >= 1);
            assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", ip).join());
        }
    }

    @Test
    void lateLogoutForDeletedAccountDoesNotRevokeRecreatedAccountWithSameUuid() throws Exception {
        try (var container = start()) {
            var auth = container.getAuthService();
            var sessions = container.getSessionService();
            var uuid = UUID.randomUUID();
            byte[] ip = {1};

            var originalLogin = auth.registerWithDetails(uuid, "Steve", "SafeExample42".toCharArray(), ip).join();
            assertEquals(SUCCESS, originalLogin.result());
            assertEquals(java.util.Optional.of(uuid), auth.unregisterAccount("Steve", null).join());

            var recreatedLogin = auth.registerWithDetails(uuid, "Steve", "NewExample43".toCharArray(), ip).join();
            assertEquals(SUCCESS, recreatedLogin.result());
            assertNotEquals(originalLogin.session().getAccountId(), recreatedLogin.session().getAccountId());

            // Simulate a stale connection still bound to the deleted account's primary key running /logout.
            sessions.bind(originalLogin.session());
            auth.revokeSavedSessions(uuid).join();

            assertEquals(1, sessions.countActiveSessions(uuid).join());
            assertEquals(SUCCESS, auth.restoreSession(uuid, "Steve", ip).join());
        }
    }

    @Test
    void pendingRevocationWithNewerClockSkewDoesNotHideValidSameIpSession() throws Exception {
        try (var container = start();
             var connection = container.getDatabaseManager().getDataSource().getConnection();
             var sql = connection.createStatement()) {
            var auth = container.getAuthService();
            var sessions = container.getSessionService();
            var uuid = UUID.randomUUID();
            byte[] ip = {7, 8};

            var first = auth.registerWithDetails(uuid, "Steve", "SafeExample42".toCharArray(), ip).join();
            assertEquals(SUCCESS, first.result());
            // Push first session's created_at forward to simulate a server with a fast clock.
            sql.execute("UPDATE sessions SET created_at = '"
                    + java.time.Instant.now().plusSeconds(120) + "' WHERE id = '" + first.session().getId() + "'");
            sessions.bind(first.session());

            sql.execute("CREATE TRIGGER reject_skew_revoke BEFORE UPDATE OF revoked_at ON sessions "
                    + "BEGIN SELECT RAISE(ABORT, 'db down'); END");
            assertThrows(java.util.concurrent.CompletionException.class, () -> auth.revokeSavedSessions(uuid).join());
            sql.execute("DROP TRIGGER reject_skew_revoke");

            var second = auth.loginWithDetails(uuid, "Steve", "SafeExample42".toCharArray(), ip).join();
            assertEquals(SUCCESS, second.result());

            var restored = auth.restoreWithDetails(uuid, "Steve", ip).join();
            assertEquals(SUCCESS, restored.result());
            assertEquals(second.session().getId(), restored.session().getId());
        }
    }
}
