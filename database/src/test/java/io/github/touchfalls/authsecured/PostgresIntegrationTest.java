package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.security.AuditEntry;
import io.github.touchfalls.authsecured.domain.security.SecurityEvent;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseAuditRepository;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseManager;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseSessionRepository;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseTotpRepository;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseAccountRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.TotpRepository;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Runs the Flyway migrations and the PostgreSQL branches of the repositories against a real
 * server. Skipped unless AUTHSECURED_TEST_PG_HOST is set; CI provides a database named, owned by
 * and with the password "authsecured" on port 5432 (override with AUTHSECURED_TEST_PG_PORT).
 */
@EnabledIfEnvironmentVariable(named = "AUTHSECURED_TEST_PG_HOST", matches = ".+")
class PostgresIntegrationTest {

    private static final List<String> warnings = new ArrayList<>();
    private static DatabaseManager database;
    private static DatabaseAccountRepository accounts;

    @BeforeAll
    static void migrate() {
        PlatformLogger logger = new PlatformLogger() {
            @Override public void info(String message) {}
            @Override public void warning(String message) { warnings.add(message); }
            @Override public void severe(String message) { warnings.add(message); }
            };
        int port = Integer.parseInt(System.getenv().getOrDefault("AUTHSECURED_TEST_PG_PORT", "5432"));
        database = new DatabaseManager(logger, "postgresql", System.getenv("AUTHSECURED_TEST_PG_HOST"), port,
                "authsecured", "authsecured", "authsecured", "", 4, "disable");
        accounts = new DatabaseAccountRepository(database);
    }

    @AfterAll
    static void close() {
        if (database != null) database.close();
    }

    // The database outlives one test run, so every test registers its own player.
    private static Account register() {
        String name = "pg" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        return accounts.save(Account.createNew(UUID.randomUUID(), name, name, "hash"), new byte[]{1}).join();
    }

    @Test
    void accountsLockAfterTheConfiguredFailuresAndUnlock() {
        Account account = register();
        Instant now = Instant.now();

        assertEquals(1, accounts.incrementFailedAttemptsAtomic(account.getId(), 2, 900, 600, now).join());
        assertFalse(accounts.findByUuid(account.getUuid()).join().orElseThrow().isLocked(now));
        assertEquals(2, accounts.incrementFailedAttemptsAtomic(account.getId(), 2, 900, 600, now).join());
        assertTrue(accounts.findByUuid(account.getUuid()).join().orElseThrow().isLocked(now));

        assertTrue(accounts.unlock(account.getId(), now).join());
        Account unlocked = accounts.findByUsernameNormalized(account.getUsernameNormalized()).join().orElseThrow();
        assertFalse(unlocked.isLocked(now));
        assertEquals(0, unlocked.getFailedLoginAttempts());
    }

    @Test
    void concurrentFailuresLockOnlyOnceAndDecaySurvivesUnrelatedWrites() {
        Account account = register();
        Long id = account.getId();
        Instant now = Instant.now();
        assertEquals(1, accounts.incrementFailedAttemptsAtomic(id, 3, 60, 10, now).join());
        assertEquals(2, accounts.incrementFailedAttemptsAtomic(id, 3, 60, 10, now).join());
        accounts.replacePasswordHash(id, "hash", "updated", now.plusSeconds(9)).join();
        assertEquals(2, accounts.incrementFailedAttemptsAtomic(id, 3, 60, 10, now.plusSeconds(10)).join());
        var first = accounts.incrementFailedAttemptsAtomic(id, 3, 60, 10, now.plusSeconds(11));
        var second = accounts.incrementFailedAttemptsAtomic(id, 3, 60, 10, now.plusSeconds(11));
        assertEquals(java.util.Set.of(0, 3), java.util.Set.of(first.join(), second.join()));
        assertTrue(accounts.findByUuid(account.getUuid()).join().orElseThrow().isLocked(now.plusSeconds(12)));
        assertEquals(1, accounts.incrementFailedAttemptsAtomic(id, 3, 60, 10, now.plusSeconds(72)).join());
    }

    @Test
    void lastLoginAddressExchangeReturnsThePriorAddress() {
        Long id = register().getId();
        assertTrue(accounts.exchangeLastLoginIpHash(id, new byte[]{1}).join().isEmpty());
        assertArrayEquals(new byte[]{1}, accounts.exchangeLastLoginIpHash(id, new byte[]{2}).join().orElseThrow());
    }

    @Test
    void concurrentRegistrationsCannotExceedThePerIpLimit() {
        // The database outlives the run, so the address must be new every time.
        byte[] ipHash = java.util.UUID.randomUUID().toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        List<java.util.concurrent.CompletableFuture<Account>> saves = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            String name = "ip" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
            saves.add(accounts.save(Account.createNew(UUID.randomUUID(), name, name, "hash"), ipHash, 3));
        }

        long saved = saves.stream().filter(save -> {
            try {
                save.join();
                return true;
            } catch (java.util.concurrent.CompletionException e) {
                assertInstanceOf(io.github.touchfalls.authsecured.ports.AccountLimitExceededException.class,
                        e.getCause(), e.toString());
                return false;
            }
        }).count();

        assertEquals(3, saved);
        assertEquals(3L, accounts.countAccountsByIpHash(ipHash).join());
    }

    @Test
    void concurrentRegistrationsOfOneNameCreateOneAccount() {
        String name = "dup" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        List<java.util.concurrent.CompletableFuture<Account>> saves = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            saves.add(accounts.save(Account.createNew(UUID.randomUUID(), name, name, "hash"), new byte[]{9}, 100));
        }

        long saved = saves.stream().filter(save -> {
            try {
                save.join();
                return true;
            } catch (java.util.concurrent.CompletionException e) {
                assertInstanceOf(io.github.touchfalls.authsecured.ports.DuplicateAccountException.class,
                        e.getCause(), e.toString());
                return false;
            }
        }).count();

        assertEquals(1, saved);
    }

    @Test
    void sessionsAreRestoredByAddressCountedExtendedAndRevoked() {
        Account account = register();
        DatabaseSessionRepository sessions = new DatabaseSessionRepository(
                database.getDataSource(), database.getDbExecutor(), true);
        byte[] home = {1, 1};
        Instant now = Instant.now();
        Session older = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), home, "server",
                now.minusSeconds(60), now.plusSeconds(600), null);
        Session newer = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), new byte[]{2, 2},
                "server", now, now.plusSeconds(600), null);
        sessions.save(older).join();
        sessions.save(newer).join();
        assertEquals(account.getUuid(), sessions.findActiveByPlayerUuid(account.getUuid()).join().orElseThrow().getPlayerUuid());

        assertEquals(2, sessions.countActiveByPlayerUuid(account.getUuid()).join());
        assertEquals(older.getId(),
                sessions.findRestorableByPlayerUuid(account.getUuid(), home).join().orElseThrow().getId());
        assertEquals(newer.getId(), sessions.findActiveByPlayerUuid(account.getUuid()).join().orElseThrow().getId());

        sessions.extendActive(List.of(newer.getId()), now.plusSeconds(3600)).join();
        assertTrue(sessions.findActiveByPlayerUuid(account.getUuid()).join().orElseThrow()
                .getExpiresAt().isAfter(now.plusSeconds(3000)));

        assertTrue(sessions.findRestorableByPlayerUuid(account.getUuid(), home).join().orElseThrow()
                .getExpiresAt().isBefore(now.plusSeconds(601)));
        var summary = sessions.summary(account.getUuid()).join();
        assertEquals(2, summary.count());
        assertTrue(summary.expiresAt().isAfter(now.plusSeconds(3000)));

        var knownSessions = sessions.findSavedSessionIds(account.getUuid()).join();
        var firstRevoke = sessions.revokeSavedSessions(account.getUuid(), knownSessions);
        var secondRevoke = sessions.revokeSavedSessions(account.getUuid(), knownSessions);
        assertEquals(Set.of(Optional.of(account.getId()), Optional.empty()), Set.of(firstRevoke.join(), secondRevoke.join()));
        assertEquals(0, sessions.countActiveByPlayerUuid(account.getUuid()).join());
        sessions.deleteExpired().join();
    }

    @Test
    void securityEventsWithJsonMetadataAreStoredAndListed() {
        Account account = register();
        DatabaseAuditRepository audit = new DatabaseAuditRepository(
                database.getDataSource(), database.getDbExecutor(), true);

        audit.recordSecurityEvent(new SecurityEvent(null, account.getId(), SecurityEventType.REGISTER_SUCCESS,
                new byte[]{1}, "{\"actor\":\"console\"}", Instant.now())).join();

        List<AuditEntry> entries = audit.findRecent(10, account.getUsernameNormalized()).join();
        assertTrue(entries.stream().anyMatch(entry -> "REGISTER_SUCCESS".equals(entry.event())),
                "stored events: " + entries + ", warnings: " + warnings);
        audit.purgeOldRecords(30, 30).join();
    }

    @Test
    void authenticatorStateSurvivesTheRoundTrip() {
        Account account = register();
        TotpRepository totp = new DatabaseTotpRepository(database.getDataSource(), database.getDbExecutor(), true);
        Instant revision = account.getPasswordChangedAt();

        byte[] secret = {7, 7, 7};
        assertFalse(totp.savePending(account.getId(), null, secret, revision.minusSeconds(1)).join());
        assertTrue(totp.savePending(account.getId(), null, secret, revision).join());
        assertFalse(totp.savePending(account.getId(), null, new byte[]{8, 8, 8}, revision).join(),
                "stale draft cannot overwrite newer pending setup");
        assertFalse(totp.enable(account.getId(), new byte[]{7, 7, 7}, revision.minusSeconds(1), 100, List.of("a", "b")).join());
        assertTrue(totp.enable(account.getId(), new byte[]{7, 7, 7}, revision, 100, List.of("a", "b")).join());
        assertFalse(totp.useStep(account.getId(), new byte[]{7, 7, 7}, revision, 100).join(), "a used step cannot be used again");
        assertFalse(totp.useStep(account.getId(), new byte[]{7, 7, 7}, revision.minusSeconds(1), 101).join());
        assertTrue(totp.useStep(account.getId(), new byte[]{7, 7, 7}, revision, 101).join());
        assertFalse(totp.consumeBackupCode(account.getId(), new byte[]{1, 1, 1}, revision, "a").join());
        assertFalse(totp.consumeBackupCode(account.getId(), secret, revision.minusSeconds(1), "a").join());
        assertTrue(totp.consumeBackupCode(account.getId(), secret, revision, "a").join());
        assertFalse(totp.consumeBackupCode(account.getId(), secret, revision, "a").join());
        assertFalse(totp.replaceBackupCodes(account.getId(), secret, revision.minusSeconds(1), 102, List.of("c")).join());

        TotpRepository.State state = totp.find(account.getId()).join().orElseThrow();
        assertTrue(state.enabled());
        assertArrayEquals(new byte[]{7, 7, 7}, state.encryptedSecret());
        assertEquals(List.of("b"), state.backupCodeHashes());

        assertFalse(totp.disable(account.getId(), new byte[]{1}, revision).join());
        assertFalse(totp.disable(account.getId(), secret, revision.minusSeconds(1)).join());
        assertTrue(totp.disable(account.getId(), secret, revision).join());
        assertFalse(totp.find(account.getId()).join().map(TotpRepository.State::enabled).orElse(false));
    }

    @Test
    void competingChangesInvalidateOnlyTheOldConnectionAndCannotRestoreOldCredentials() {
        Account account = register();
        var repository = new DatabaseSessionRepository(database.getDataSource(), database.getDbExecutor(), true);
        var sessions = new io.github.touchfalls.authsecured.application.SessionService(repository, true, 30);
        var original = sessions.createSession(account.getId(), account.getUuid(), new byte[]{1}, "server",
                account.getPasswordChangedAt()).join();
        sessions.bind(original);
        var stale = new ArrayList<Session>();
        sessions.checkOnlineCredentials(stale::add).join();
        assertTrue(stale.isEmpty());

        Instant now = account.getPasswordChangedAt().plusSeconds(1);
        var first = accounts.updatePasswordHash(account.getId(), "hash", "one", now, null);
        var second = accounts.updatePasswordHash(account.getId(), "hash", "two", now, null);
        assertNotEquals(first.join().updated(), second.join().updated());
        assertFalse(accounts.resetFailedAttemptsAtomic(account.getId(), account.getPasswordChangedAt(), now).join());
        assertThrows(java.util.concurrent.CompletionException.class, () -> sessions.createSession(
                account.getId(), account.getUuid(), new byte[]{1}, "server", account.getPasswordChangedAt()).join());
        assertEquals(0, sessions.countActiveSessions(account.getUuid()).join());
        sessions.checkOnlineCredentials(stale::add).join();
        assertEquals(List.of(original), stale);

        var fresh = sessions.createSession(account.getId(), account.getUuid(), new byte[]{1}, "server", now).join();
        sessions.bind(fresh);
        assertFalse(sessions.unbindIfCurrent(original));
        assertTrue(accounts.delete(account.getId()).join());
        sessions.checkOnlineCredentials(stale::add).join();
        assertEquals(List.of(original, fresh), stale);
        assertTrue(sessions.unbindIfCurrent(fresh));
    }

    @Test
    void concurrentRecoveryAndChangeCannotBothCommit() {
        var account = register();
        var now = account.getPasswordChangedAt().plusSeconds(1);
        var change = accounts.updatePasswordHash(account.getId(), "hash", "changed", now, null);
        var reset = accounts.updatePasswordHash(account.getId(), "hash", "temporary", now, now.plusSeconds(600));
        assertNotEquals(change.join().updated(), reset.join().updated());
        var saved = accounts.findByUuid(account.getUuid()).join().orElseThrow();
        assertEquals(reset.join().updated(), saved.isPasswordChangeRequired());
        assertEquals(reset.join().updated() ? "temporary" : "changed", saved.getPasswordHash());
    }

    @Test
    void revokeSavedSessionsPreservesSessionsInsertedAfterTheSnapshotDespiteClockSkew() {
        Account account = register();
        var sessions = new DatabaseSessionRepository(database.getDataSource(), database.getDbExecutor(), true);
        Instant now = Instant.now();
        UUID playerUuid = account.getUuid();
        byte[] firstAddress = {1};
        byte[] laterAddress = {3};
        Session fastClock = Session.create(account.getId(), playerUuid, firstAddress, "s1", now.plusSeconds(30), 600);
        Session sameClock = Session.create(account.getId(), playerUuid, new byte[]{2}, "s2", now, 600);
        Session slowClock = Session.create(account.getId(), playerUuid, laterAddress, "s3", now.minusSeconds(30), 600);
        sessions.save(fastClock).join();
        sessions.save(sameClock).join();
        var knownSessions = sessions.findSavedSessionIds(playerUuid).join();
        assertEquals(Set.of(fastClock.getId(), sameClock.getId()), knownSessions);
        var candidate = sessions.findRestorableByPlayerUuid(playerUuid, firstAddress).join().orElseThrow();
        assertTrue(sessions.isRestorable(candidate).join());
        sessions.save(slowClock).join();

        assertEquals(Optional.of(account.getId()), sessions.revokeSavedSessions(playerUuid, knownSessions).join());
        assertEquals(Optional.empty(), sessions.revokeSavedSessions(playerUuid, knownSessions).join());
        assertEquals(1, sessions.countActiveByPlayerUuid(playerUuid).join());
        assertFalse(sessions.isRestorable(candidate).join());
        assertTrue(sessions.findRestorableByPlayerUuid(playerUuid, firstAddress).join().isEmpty());
        var restored = sessions.findRestorableByPlayerUuid(playerUuid, laterAddress).join().orElseThrow();
        assertEquals(slowClock.getId(), restored.getId());
        assertTrue(sessions.isRestorable(restored).join());
    }

    @Test
    void deletingOldPrimaryKeyCascadesItsSessionsAndPreservesRecreatedAccountWithSameUuid() {
        UUID sharedUuid = UUID.randomUUID();
        String name = "pk" + sharedUuid.toString().replace("-", "").substring(0, 12);
        var sessions = new DatabaseSessionRepository(database.getDataSource(), database.getDbExecutor(), true);

        Account first = accounts.save(Account.createNew(sharedUuid, name, name, "hash1"), new byte[]{1}).join();
        Session firstSession = Session.create(first.getId(), sharedUuid, new byte[]{1}, "s1", 600);
        sessions.save(firstSession).join();
        assertEquals(1, sessions.countActiveByPlayerUuid(sharedUuid).join());

        // Cascade delete of the original account removes its sessions.
        assertTrue(accounts.delete(first.getId()).join());
        assertEquals(0, sessions.countActiveByPlayerUuid(sharedUuid).join());

        // Recreate account with the SAME UUID and save a fresh session.
        Account recreated = accounts.save(Account.createNew(sharedUuid, name, name, "hash2"), new byte[]{1}).join();
        assertNotEquals(first.getId(), recreated.getId());
        Session secondSession = Session.create(recreated.getId(), sharedUuid, new byte[]{1}, "s1", 600);
        sessions.save(secondSession).join();

        // Stale delete targeting first.getId() must not remove the recreated account or its session.
        assertFalse(accounts.delete(first.getId()).join());
        assertEquals(recreated.getId(), accounts.findByUuid(sharedUuid).join().orElseThrow().getId());
        assertEquals(1, sessions.countActiveByPlayerUuid(sharedUuid).join());
        assertEquals(secondSession.getId(), sessions.findActiveByPlayerUuid(sharedUuid).join().orElseThrow().getId());
    }

    @Test
    void findRevokedSessionIdsAndCheckOnlineCredentialsDetectRemoteRevocationOnly() {
        Account account = register();
        var sessions = new DatabaseSessionRepository(database.getDataSource(), database.getDbExecutor(), true);
        Instant now = Instant.now();
        Session active = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), new byte[]{1}, "s1",
                now.minusSeconds(30), now.plusSeconds(600), null, account.getPasswordChangedAt(), 0);
        Session expired = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), new byte[]{1}, "s2",
                now.minusSeconds(120), now.minusSeconds(60), null, account.getPasswordChangedAt(), 0);
        Session local = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), new byte[]{1}, "s3",
                now.minusSeconds(10), now.plusSeconds(600), null, account.getPasswordChangedAt(), 0);
        sessions.save(active).join();
        sessions.save(expired).join();
        sessions.save(local).join();

        assertTrue(sessions.isRestorable(active).join());
        Session wrongAccount = new Session(active.getId(), account.getId() + 999_999L, account.getUuid(), new byte[]{1}, "s1",
                active.getCreatedAt(), active.getExpiresAt(), null, account.getPasswordChangedAt(), 0);
        assertFalse(sessions.isRestorable(wrongAccount).join());

        assertEquals(Optional.of(account.getId()),
                sessions.revokeSavedSessionsByAccount(account.getId(), Set.of(active.getId(), local.getId())).join());
        assertEquals(Set.of(active.getId(), local.getId()),
                sessions.findSessionStates(List.of(active.getId(), expired.getId(), local.getId())).join().revoked());

        var service = new io.github.touchfalls.authsecured.application.SessionService(sessions, true, true, 600, true);
        service.bind(active);
        List<Session> stale = new ArrayList<>();
        service.checkOnlineCredentials(stale::add).join();
        assertEquals(List.of(active), stale);

        stale.clear();
        service.bind(expired);
        service.checkOnlineCredentials(stale::add).join();
        assertTrue(stale.isEmpty());

        service.bind(local.withRevokedAt(now));
        service.checkOnlineCredentials(stale::add).join();
        assertTrue(stale.isEmpty());
    }

    @Test
    void recoveryRejectsRevocationRemovedByCleanup() throws Exception {
        Account account = register();
        var sessions = new DatabaseSessionRepository(database.getDataSource(), database.getDbExecutor(), true);
        Session session = Session.create(account.getId(), account.getUuid(), new byte[]{1}, "s1", 600)
                .withCredentials(account.getPasswordChangedAt(), 0);
        sessions.save(session).join();
        UUID absent = UUID.randomUUID();
        var empty = sessions.findSessionStates(List.of(absent)).join();
        assertEquals(Set.of(absent), empty.missing());
        assertNotNull(empty.checkedAt());
        var intermittent = org.mockito.Mockito.spy(sessions);
        org.mockito.Mockito.doReturn(java.util.concurrent.CompletableFuture.failedFuture(new IllegalStateException("offline")))
                .doCallRealMethod().when(intermittent).credentialTimes(org.mockito.ArgumentMatchers.anyCollection());
        var service = new io.github.touchfalls.authsecured.application.SessionService(intermittent, true, true, 600, true);
        service.bind(session);
        List<Session> stale = new ArrayList<>();
        assertThrows(java.util.concurrent.CompletionException.class, () -> service.checkOnlineCredentials(stale::add).join());

        sessions.revokeSavedSessionsByAccount(account.getId(), Set.of(session.getId())).join();
        try (var conn = database.getDataSource().getConnection();
             var statement = conn.prepareStatement("UPDATE sessions SET revoked_at = ? WHERE id = ?")) {
            statement.setTimestamp(1, java.sql.Timestamp.from(Instant.now().minusSeconds(600)));
            statement.setObject(2, session.getId());
            statement.executeUpdate();
        }
        sessions.deleteExpired().join();
        assertTrue(sessions.findSessionStates(List.of(session.getId())).join().revoked().isEmpty());
        service.checkOnlineCredentials(stale::add).join();
        assertEquals(List.of(session), stale);
    }

    @Test
    void revocationAndCleanupUseDatabaseClockWhenBackendClocksDiffer() throws Exception {
        Account account = register();
        var executor = org.mockito.Mockito.mock(java.util.concurrent.ExecutorService.class);
        org.mockito.Mockito.doAnswer(call -> {
            ((Runnable) call.getArgument(0)).run();
            return null;
        }).when(executor).execute(org.mockito.ArgumentMatchers.any(Runnable.class));
        var sessions = new DatabaseSessionRepository(database.getDataSource(), executor, true);
        Session first = Session.create(account.getId(), account.getUuid(), new byte[]{1}, "slow", 3600);
        Session second = Session.create(account.getId(), account.getUuid(), new byte[]{1}, "slow", 3600);
        sessions.save(first).join();
        sessions.save(second).join();
        Instant actualTime = Instant.now();
        Instant slowTime = actualTime.minusSeconds(600);
        Instant fastTime = actualTime.plusSeconds(600);
        try (var clock = org.mockito.Mockito.mockStatic(Instant.class, org.mockito.Mockito.CALLS_REAL_METHODS)) {
            clock.when(Instant::now).thenReturn(slowTime);
            sessions.revokeSavedSessions(account.getUuid(), Set.of(first.getId())).join();
            sessions.revokeSavedSessionsByAccount(account.getId(), Set.of(second.getId())).join();
        }
        try (var clock = org.mockito.Mockito.mockStatic(Instant.class, org.mockito.Mockito.CALLS_REAL_METHODS)) {
            clock.when(Instant::now).thenReturn(fastTime);
            sessions.deleteExpired().join();
        }
        assertEquals(Set.of(first.getId(), second.getId()),
                sessions.findSessionStates(List.of(first.getId(), second.getId())).join().revoked());
    }

    @Test
    void sessionLifetimeUsesDatabaseClockAcrossSkewedBackends() throws Exception {
        Account account = register();
        var executor = org.mockito.Mockito.mock(java.util.concurrent.ExecutorService.class);
        org.mockito.Mockito.doAnswer(call -> { ((Runnable) call.getArgument(0)).run(); return null; })
                .when(executor).execute(org.mockito.ArgumentMatchers.any(Runnable.class));
        var sessions = new DatabaseSessionRepository(database.getDataSource(), executor, true);
        Instant actual = Instant.now();
        Instant slow = actual.minusSeconds(600);
        Instant fast = actual.plusSeconds(600);
        Session session = Session.create(account.getId(), account.getUuid(), new byte[]{1}, "slow", slow, 120)
                .withCredentials(account.getPasswordChangedAt(), 0);
        try (var clock = org.mockito.Mockito.mockStatic(Instant.class, org.mockito.Mockito.CALLS_REAL_METHODS)) {
            clock.when(Instant::now).thenReturn(slow);
            sessions.saveForDuration(session).join();
        }
        try (var clock = org.mockito.Mockito.mockStatic(Instant.class, org.mockito.Mockito.CALLS_REAL_METHODS)) {
            clock.when(Instant::now).thenReturn(fast);
            sessions.deleteExpired().join();
            assertEquals(1, sessions.countActiveByPlayerUuid(account.getUuid()).join());
            Session restored = sessions.findRestorableByPlayerUuid(account.getUuid(), new byte[]{1}).join().orElseThrow();
            assertTrue(restored.isValid(fast));
            var service = new io.github.touchfalls.authsecured.application.SessionService(sessions, true, true, 120, true);
            assertTrue(service.isValidActiveSession(account.getUuid(), new byte[]{1}).join());
            assertTrue(sessions.isRestorable(restored).join());
            assertTrue(sessions.summary(account.getUuid()).join().expiresAt().isAfter(fast));
            sessions.extendActiveForDuration(List.of(session.getId()), 300).join();
            assertTrue(sessions.findActiveByPlayerUuid(account.getUuid()).join().orElseThrow()
                    .getExpiresAt().isAfter(fast.plusSeconds(250)));
            assertEquals(Optional.of(account.getId()),
                    sessions.revokeSavedSessionsByAccount(account.getId(), Set.of(session.getId())).join());
        }
        assertTrue(sessions.findSessionStates(List.of(session.getId())).join().revoked().contains(session.getId()));
    }

    @Test
    void accountScopedRevocationPreservesRecreatedAccountWithSameUuid() {
        UUID sharedUuid = UUID.randomUUID();
        String name = "ac" + sharedUuid.toString().replace("-", "").substring(0, 12);
        var sessions = new DatabaseSessionRepository(database.getDataSource(), database.getDbExecutor(), true);

        Account first = accounts.save(Account.createNew(sharedUuid, name, name, "hash1"), new byte[]{1}).join();
        Session firstSession = Session.create(first.getId(), sharedUuid, new byte[]{1}, "s1", 600);
        sessions.save(firstSession).join();

        assertTrue(accounts.delete(first.getId()).join());
        Account recreated = accounts.save(Account.createNew(sharedUuid, name, name, "hash2"), new byte[]{1}).join();
        Session secondSession = Session.create(recreated.getId(), sharedUuid, new byte[]{1}, "s1", 600);
        sessions.save(secondSession).join();

        assertTrue(sessions.findSavedSessionIdsByAccount(first.getId()).join().isEmpty());
        assertEquals(Optional.empty(), sessions.revokeSavedSessionsByAccount(
                first.getId(), Set.of(firstSession.getId(), secondSession.getId())).join());
        assertEquals(Set.of(secondSession.getId()), sessions.findSavedSessionIdsByAccount(recreated.getId()).join());
        assertEquals(secondSession.getId(),
                sessions.findRestorableByPlayerUuid(sharedUuid, new byte[]{1}).join().orElseThrow().getId());
    }

    @Test
    void findRestorableWithExcludedIdsSkipsPendingSessionAndPreservesIpAndStatusChecks() throws Exception {
        Account account = register();
        var sessions = new DatabaseSessionRepository(database.getDataSource(), database.getDbExecutor(), true);
        byte[] ip = {6, 6};
        Instant now = Instant.now();
        Session olderValid = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), ip, "s-slow",
                now.minusSeconds(60), now.plusSeconds(600), null);
        Session newerPending = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), ip, "s-fast",
                now.plusSeconds(60), now.plusSeconds(600), null);
        sessions.save(olderValid).join();
        sessions.save(newerPending).join();

        assertEquals(newerPending.getId(),
                sessions.findRestorableByPlayerUuid(account.getUuid(), ip).join().orElseThrow().getId());
        assertEquals(olderValid.getId(),
                sessions.findRestorableByPlayerUuid(account.getUuid(), ip, Set.of(newerPending.getId())).join().orElseThrow().getId());
        assertTrue(sessions.findRestorableByPlayerUuid(account.getUuid(), new byte[]{9, 9}, Set.of(newerPending.getId())).join().isEmpty());

        try (var conn = database.getDataSource().getConnection();
             var stmt = conn.prepareStatement("UPDATE accounts SET status = ?, locked_until = ? WHERE id = ?")) {
            stmt.setString(1, "SUSPENDED");
            stmt.setTimestamp(2, null);
            stmt.setLong(3, account.getId());
            stmt.executeUpdate();
        }
        assertTrue(sessions.findRestorableByPlayerUuid(account.getUuid(), ip, Set.of(newerPending.getId())).join().isEmpty());
    }

    @Test
    void deleteExpiredRetainsRecentRevokedTombstonesAndPurgesOldOnes() {
        Account account = register();
        var sessions = new DatabaseSessionRepository(database.getDataSource(), database.getDbExecutor(), true);
        Instant now = Instant.now();
        Session recentRevoked = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), new byte[]{1}, "s1",
                now.minusSeconds(30), now.minusSeconds(1), now.minusSeconds(10));
        Session oldRevoked = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), new byte[]{1}, "s1",
                now.minusSeconds(900), now.plusSeconds(600), now.minusSeconds(600));
        Session expired = new Session(UUID.randomUUID(), account.getId(), account.getUuid(), new byte[]{1}, "s1",
                now.minusSeconds(120), now.minusSeconds(60), null);
        sessions.save(recentRevoked).join();
        sessions.save(oldRevoked).join();
        sessions.save(expired).join();

        sessions.deleteExpired().join();

        assertEquals(Set.of(recentRevoked.getId()),
                sessions.findSessionStates(List.of(recentRevoked.getId(), oldRevoked.getId(), expired.getId())).join().revoked());
    }
}
