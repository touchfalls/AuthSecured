package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseManager;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseSessionRepository;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseAccountRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.*;

class DatabaseSessionRepositoryTest {

    private DatabaseManager databaseManager;
    private DatabaseSessionRepository repository;

    private static final PlatformLogger DUMMY_LOGGER = new PlatformLogger() {
        @Override public void info(String message) {}
        @Override public void warning(String message) {}
        @Override public void severe(String message) {}
    };

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        File dbFile = tempDir.resolve("test_session.db").toFile();
        databaseManager = new DatabaseManager(DUMMY_LOGGER, "sqlite", "", 0, "", "", "", dbFile.getAbsolutePath(), 2);
        repository = new DatabaseSessionRepository(databaseManager.getDataSource(), databaseManager.getDbExecutor(), false);
    }

    @AfterEach
    void tearDown() {
        if (databaseManager != null) {
            databaseManager.close();
        }
    }

    @Test
    @DisplayName("Verify session creation, lookup by UUID, and revocation")
    void testSessionLifecycle() {
        UUID playerUuid = UUID.randomUUID();
        Long accountId = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "SessionUser", "sessionuser", "hash"), null).join().getId();
        Session session = Session.create(accountId, playerUuid, "server-1", 1800);

        // Save session
        repository.save(session).join();
        assertEquals(playerUuid, repository.findActiveByPlayerUuid(playerUuid).join().orElseThrow().getPlayerUuid());

        // Revoke session
        assertEquals(Optional.of(accountId), repository.revokeSavedSessions(playerUuid,
                repository.findSavedSessionIds(playerUuid).join()).join());

        // Verify session is no longer active
        Optional<Session> revoked = repository.findActiveByPlayerUuid(playerUuid).join();
        assertTrue(revoked.isEmpty());
    }

    @Test
    @DisplayName("Counts only valid sessions of the account")
    void countsActiveSessionsOfTheAccount() {
        UUID playerUuid = UUID.randomUUID();
        Long accountId = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "CountUser", "countuser", "hash"), null).join().getId();
        Session first = Session.create(accountId, playerUuid, "server-1", 1800);
        Session second = Session.create(accountId, playerUuid, "server-2", 1800);
        Session expired = Session.create(accountId, playerUuid, "server-3", -60);
        repository.save(first).join();
        repository.save(second).join();
        repository.save(expired).join();

        assertEquals(2, repository.countActiveByPlayerUuid(playerUuid).join());

        repository.revokeSavedSessions(playerUuid, repository.findSavedSessionIds(playerUuid).join()).join();
        assertEquals(0, repository.countActiveByPlayerUuid(playerUuid).join());
        assertEquals(0, repository.countActiveByPlayerUuid(UUID.randomUUID()).join());
    }

    @Test
    void restoreMatchesTheAddressAmongAllSessionsAndSkipsSuspendedAccounts() throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Long accountId = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "RestoreUser", "restoreuser", "hash"), null).join().getId();
        byte[] home = {1, 1};
        byte[] cafe = {2, 2};
        Instant now = Instant.now();
        Session older = new Session(UUID.randomUUID(), accountId, playerUuid, home, "server",
                now.minusSeconds(60), now.plusSeconds(600), null);
        Session newer = new Session(UUID.randomUUID(), accountId, playerUuid, cafe, "server",
                now, now.plusSeconds(600), null);
        repository.save(older).join();
        repository.save(newer).join();

        // The older session is not the newest one, but it is the one for this address.
        assertEquals(older.getId(), repository.findRestorableByPlayerUuid(playerUuid, home).join().orElseThrow().getId());
        assertEquals(newer.getId(), repository.findRestorableByPlayerUuid(playerUuid, null).join().orElseThrow().getId());
        assertTrue(repository.findRestorableByPlayerUuid(playerUuid, new byte[]{9}).join().isEmpty());

        setAccountStatus(accountId, "LOCKED", now.plusSeconds(900).toString());
        assertTrue(repository.findRestorableByPlayerUuid(playerUuid, home).join().isPresent(),
                "a timed lock from wrong passwords must not log the owner out");
        setAccountStatus(accountId, "LOCKED", null);
        assertTrue(repository.findRestorableByPlayerUuid(playerUuid, home).join().isEmpty());
        setAccountStatus(accountId, "SUSPENDED", null);
        assertTrue(repository.findRestorableByPlayerUuid(playerUuid, home).join().isEmpty());
        assertTrue(repository.findActiveByPlayerUuid(playerUuid).join().isPresent(),
                "logout still finds the sessions of a suspended account");
    }

    private void setAccountStatus(Long accountId, String status, String lockedUntil) throws Exception {
        try (Connection connection = databaseManager.getDataSource().getConnection();
             var statement = connection.prepareStatement("UPDATE accounts SET status = ?, locked_until = ? WHERE id = ?")) {
            statement.setString(1, status);
            statement.setString(2, lockedUntil);
            statement.setLong(3, accountId);
            statement.executeUpdate();
        }
    }

    @Test
    void removesExpiredSessions() throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Long accountId = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "ExpiredUser", "expireduser", "hash"), null).join().getId();
        repository.save(new Session(UUID.randomUUID(), accountId, playerUuid, null, "server",
                Instant.now().minusSeconds(120), Instant.now().minusSeconds(60), null)).join();
        repository.deleteExpired().join();
        try (Connection connection = databaseManager.getDataSource().getConnection();
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT COUNT(*) FROM sessions")) {
            assertTrue(rows.next());
            assertEquals(0, rows.getInt(1));
        }
    }

    @Test
    void extendActiveMovesOnlyStillValidSessions() throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Long accountId = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "ExtendUser", "extenduser", "hash"), null).join().getId();
        Instant now = Instant.now();
        Session active = new Session(UUID.randomUUID(), accountId, playerUuid, null, "server",
                now.minusSeconds(60), now.plusSeconds(30), null);
        Session expired = new Session(UUID.randomUUID(), accountId, playerUuid, null, "server",
                now.minusSeconds(120), now.minusSeconds(60), null);
        Session revoked = new Session(UUID.randomUUID(), accountId, playerUuid, null, "server",
                now.minusSeconds(30), now.plusSeconds(30), now.minusSeconds(10));
        Session other = new Session(UUID.randomUUID(), accountId, playerUuid, new byte[]{2}, "server",
                now.minusSeconds(90), now.plusSeconds(60), null);
        repository.save(other).join();
        repository.save(active).join();
        repository.save(expired).join();
        repository.save(revoked).join();

        Instant extendedUntil = now.plusSeconds(3_600);
        repository.extendActive(List.of(active.getId(), expired.getId(), revoked.getId()), extendedUntil).join();

        assertEquals(extendedUntil, repository.findActiveByPlayerUuid(playerUuid).join().orElseThrow().getExpiresAt());
        try (Connection connection = databaseManager.getDataSource().getConnection();
             var statement = connection.prepareStatement("SELECT expires_at FROM sessions WHERE id = ?")) {
            for (Session unchanged : List.of(expired, revoked, other)) {
                statement.setString(1, unchanged.getId().toString());
                try (ResultSet row = statement.executeQuery()) {
                    assertTrue(row.next());
                    assertEquals(unchanged.getExpiresAt(), Instant.parse(row.getString(1)));
                }
            }
        }
    }

    @Test
    void databaseWorkRunsOnNamedThreads() throws Exception {
        String thread = databaseManager.getDbExecutor().submit(() -> Thread.currentThread().getName()).get();
        assertTrue(thread.startsWith("authsecured-database-"), thread);
    }

    @Test
    void migrationAndNewWritesOrderFractionalSecondsCorrectly() throws Exception {
        UUID uuid = UUID.randomUUID();
        Long id = new DatabaseAccountRepository(databaseManager)
                .save(Account.createNew(uuid, "Dates", "dates", "hash"), null).join().getId();
        Instant whole = Instant.parse("2026-01-01T00:00:00Z");
        Instant expiry = Instant.now().plusSeconds(60);
        Session first = new Session(UUID.randomUUID(), id, uuid, null, "server", whole, expiry, null);
        Session later = new Session(UUID.randomUUID(), id, uuid, null, "server", whole.plusMillis(500), expiry, null);
        repository.save(first).join();
        repository.save(later).join();
        assertEquals(later.getId(), repository.findActiveByPlayerUuid(uuid).join().orElseThrow().getId());
        try (Connection conn = databaseManager.getDataSource().getConnection(); Statement sql = conn.createStatement()) {
            sql.executeUpdate("UPDATE sessions SET created_at = replace(created_at, '.000000000Z', 'Z')");
            sql.executeUpdate("UPDATE sessions SET created_at = replace(created_at, '.500000000Z', '.500Z')");
            sql.executeUpdate("UPDATE authsecured_schema_version SET version = 6");
        }
        databaseManager.runMigrations();
        assertEquals(later.getId(), repository.findActiveByPlayerUuid(uuid).join().orElseThrow().getId());
    }

    @Test
    void revokeSavedSessionsPreservesSessionsInsertedAfterTheSnapshotDespiteClockSkew() {
        UUID playerUuid = UUID.randomUUID();
        Long accountId = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "SnapshotUser", "snapshotuser", "hash"), null).join().getId();
        Instant now = Instant.now();
        byte[] firstAddress = {1};
        byte[] laterAddress = {3};
        Session fastClock = Session.create(accountId, playerUuid, firstAddress, "server-1", now.plusSeconds(30), 1800);
        Session sameClock = Session.create(accountId, playerUuid, new byte[]{2}, "server-2", now, 1800);
        Session slowClock = Session.create(accountId, playerUuid, laterAddress, "server-3", now.minusSeconds(30), 1800);
        repository.save(fastClock).join();
        repository.save(sameClock).join();
        var knownSessions = repository.findSavedSessionIds(playerUuid).join();
        assertEquals(Set.of(fastClock.getId(), sameClock.getId()), knownSessions);
        var candidate = repository.findRestorableByPlayerUuid(playerUuid, firstAddress).join().orElseThrow();
        assertTrue(repository.isRestorable(candidate).join());
        repository.save(slowClock).join();
        assertEquals(3, repository.countActiveByPlayerUuid(playerUuid).join());

        assertEquals(Optional.empty(), repository.revokeSavedSessions(UUID.randomUUID(), knownSessions).join());
        assertEquals(Optional.of(accountId), repository.revokeSavedSessions(playerUuid, knownSessions).join());
        assertEquals(Optional.empty(), repository.revokeSavedSessions(playerUuid, knownSessions).join());
        assertEquals(1, repository.countActiveByPlayerUuid(playerUuid).join());
        assertFalse(repository.isRestorable(candidate).join());
        assertTrue(repository.findRestorableByPlayerUuid(playerUuid, firstAddress).join().isEmpty());
        var restored = repository.findRestorableByPlayerUuid(playerUuid, laterAddress).join().orElseThrow();
        assertEquals(slowClock.getId(), restored.getId());
        assertTrue(repository.isRestorable(restored).join());
    }

    @Test
    void findRevokedSessionIdsDetectsRemoteRevocationOnlyAndIsRestorableMatchesAccountId() {
        UUID playerUuid = UUID.randomUUID();
        Account account = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "RevokeCheck", "revokecheck", "hash"), null).join();
        Instant now = Instant.now();
        Session active = new Session(UUID.randomUUID(), account.getId(), playerUuid, new byte[]{1}, "s1",
                now.minusSeconds(30), now.plusSeconds(600), null, account.getPasswordChangedAt(), 0);
        Session expired = new Session(UUID.randomUUID(), account.getId(), playerUuid, new byte[]{1}, "s2",
                now.minusSeconds(120), now.minusSeconds(60), null, account.getPasswordChangedAt(), 0);
        Session locallyRevoked = new Session(UUID.randomUUID(), account.getId(), playerUuid, new byte[]{1}, "s3",
                now.minusSeconds(10), now.plusSeconds(600), null, account.getPasswordChangedAt(), 0);
        repository.save(active).join();
        repository.save(expired).join();
        repository.save(locallyRevoked).join();

        assertTrue(repository.isRestorable(active).join());
        Session wrongAccount = new Session(active.getId(), account.getId() + 999L, playerUuid, new byte[]{1}, "s1",
                active.getCreatedAt(), active.getExpiresAt(), null, account.getPasswordChangedAt(), 0);
        assertFalse(repository.isRestorable(wrongAccount).join());

        // Revoke active on another server; locallyRevoked is marked revoked in DB AND on its bound object.
        assertEquals(Optional.of(account.getId()),
                repository.revokeSavedSessionsByAccount(account.getId(), Set.of(active.getId(), locallyRevoked.getId())).join());
        assertEquals(Set.of(active.getId(), locallyRevoked.getId()),
                repository.findSessionStates(List.of(active.getId(), expired.getId(), locallyRevoked.getId())).join().revoked());

        var service = new io.github.touchfalls.authsecured.application.SessionService(repository, true, true, 600, true);
        service.bind(active);
        List<Session> stale = new java.util.ArrayList<>();
        service.checkOnlineCredentials(stale::add).join();
        assertEquals(List.of(active), stale);

        // Merely expired session and locally /sessions-revoked session are not kicked by remote revocation check.
        stale.clear();
        service.bind(expired);
        service.checkOnlineCredentials(stale::add).join();
        assertTrue(stale.isEmpty());

        service.bind(locallyRevoked.withRevokedAt(now));
        service.checkOnlineCredentials(stale::add).join();
        assertTrue(stale.isEmpty());
    }

    @Test
    void recoveryRejectsRevocationRemovedByCleanup() throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Account account = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "RecoveryUser", "recoveryuser", "hash"), null).join();
        Session session = Session.create(account.getId(), playerUuid, new byte[]{1}, "s1", 600)
                .withCredentials(account.getPasswordChangedAt(), 0);
        repository.save(session).join();
        UUID otherUuid = UUID.randomUUID();
        Account other = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                otherUuid, "HealthyUser", "healthyuser", "hash"), null).join();
        Session healthy = Session.create(other.getId(), otherUuid, new byte[]{2}, "s1", 600)
                .withCredentials(other.getPasswordChangedAt(), 0);
        repository.save(healthy).join();
        var intermittent = org.mockito.Mockito.spy(repository);
        org.mockito.Mockito.doReturn(java.util.concurrent.CompletableFuture.failedFuture(new IllegalStateException("offline")))
                .doCallRealMethod().when(intermittent).credentialTimes(org.mockito.ArgumentMatchers.anyCollection());
        var service = new io.github.touchfalls.authsecured.application.SessionService(intermittent, true, true, 600, true);
        service.bind(session);
        service.bind(healthy);
        List<Session> stale = new java.util.ArrayList<>();
        assertThrows(java.util.concurrent.CompletionException.class, () -> service.checkOnlineCredentials(stale::add).join());

        repository.revokeSavedSessionsByAccount(account.getId(), Set.of(session.getId())).join();
        try (Connection conn = databaseManager.getDataSource().getConnection();
             var statement = conn.prepareStatement("UPDATE sessions SET revoked_at = ? WHERE id = ?")) {
            statement.setString(1, Instant.now().minusSeconds(600).toString());
            statement.setString(2, session.getId().toString());
            statement.executeUpdate();
        }
        repository.deleteExpired().join();
        assertTrue(repository.findSessionStates(List.of(session.getId())).join().revoked().isEmpty());
        service.checkOnlineCredentials(stale::add).join();
        assertEquals(List.of(session), stale);

        // A stalled server can miss the retention window without a failed query.
        var stalled = new io.github.touchfalls.authsecured.application.SessionService(repository, true, true, 600, true);
        stalled.bind(session);
        var lastCheck = stalled.getClass().getDeclaredField("lastCredentialCheckNanos");
        lastCheck.setAccessible(true);
        lastCheck.setLong(stalled, System.nanoTime() - java.util.concurrent.TimeUnit.MINUTES.toNanos(6));
        stale.clear();
        stalled.checkOnlineCredentials(stale::add).join();
        assertEquals(List.of(session), stale);
    }

    @Test
    void recoveryKeepsSessionsAlreadyKnownToHaveExpired() {
        UUID playerUuid = UUID.randomUUID();
        Account account = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "ExpiredUser", "expireduser", "hash"), null).join();
        Session session = Session.create(account.getId(), playerUuid, new byte[]{1}, "s1", -60)
                .withCredentials(account.getPasswordChangedAt(), 0);
        repository.save(session).join();

        var intermittent = org.mockito.Mockito.spy(repository);
        var service = new io.github.touchfalls.authsecured.application.SessionService(intermittent, true, true, 600, true);
        service.bind(session);
        List<Session> stale = new java.util.ArrayList<>();
        service.checkOnlineCredentials(stale::add).join();
        repository.deleteExpired().join();
        service.checkOnlineCredentials(stale::add).join();
        assertTrue(stale.isEmpty());

        var unobserved = new io.github.touchfalls.authsecured.application.SessionService(repository, true, true, 600, true);
        unobserved.bind(session);
        List<Session> rejected = new java.util.ArrayList<>();
        unobserved.checkOnlineCredentials(rejected::add).join();
        unobserved.checkOnlineCredentials(rejected::add).join();
        assertEquals(List.of(session, session), rejected);

        org.mockito.Mockito.doReturn(java.util.concurrent.CompletableFuture.failedFuture(new IllegalStateException("offline")))
                .doCallRealMethod().when(intermittent).credentialTimes(org.mockito.ArgumentMatchers.anyCollection());
        assertThrows(java.util.concurrent.CompletionException.class, () -> service.checkOnlineCredentials(stale::add).join());
        service.checkOnlineCredentials(stale::add).join();
        assertTrue(stale.isEmpty());
    }

    @Test
    void accountScopedRevocationPreservesRecreatedAccountWithSameUuidAndHandlesDeletedAccount() {
        UUID sharedUuid = UUID.randomUUID();
        var accounts = new DatabaseAccountRepository(databaseManager);
        Account first = accounts.save(Account.createNew(sharedUuid, "SameUuid", "sameuuid", "hash1"), null).join();
        Session firstSession = Session.create(first.getId(), sharedUuid, new byte[]{1}, "s1", 600);
        repository.save(firstSession).join();

        assertTrue(accounts.delete(first.getId()).join());
        Account recreated = accounts.save(Account.createNew(sharedUuid, "SameUuid", "sameuuid", "hash2"), null).join();
        assertNotEquals(first.getId(), recreated.getId());
        Session secondSession = Session.create(recreated.getId(), sharedUuid, new byte[]{1}, "s1", 600);
        repository.save(secondSession).join();

        // Stale snapshot/revocation targeting the deleted primary key must not touch the recreated account.
        assertTrue(repository.findSavedSessionIdsByAccount(first.getId()).join().isEmpty());
        assertEquals(Optional.empty(), repository.revokeSavedSessionsByAccount(
                first.getId(), Set.of(firstSession.getId(), secondSession.getId())).join());
        assertEquals(Set.of(secondSession.getId()), repository.findSavedSessionIdsByAccount(recreated.getId()).join());
        assertEquals(secondSession.getId(), repository.findRestorableByPlayerUuid(sharedUuid, new byte[]{1}).join().orElseThrow().getId());

        assertEquals(Optional.of(recreated.getId()),
                repository.revokeSavedSessionsByAccount(recreated.getId(), Set.of(secondSession.getId())).join());
        assertTrue(repository.findRestorableByPlayerUuid(sharedUuid, new byte[]{1}).join().isEmpty());
    }

    @Test
    void findRestorableWithExcludedIdsSkipsPendingClockSkewSessionAndPreservesIpAndStatusChecks() throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Long accountId = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "SkewUser", "skewuser", "hash"), null).join().getId();
        byte[] ip = {5, 5};
        Instant now = Instant.now();
        Session olderValid = new Session(UUID.randomUUID(), accountId, playerUuid, ip, "s-slow",
                now.minusSeconds(60), now.plusSeconds(600), null);
        Session newerPending = new Session(UUID.randomUUID(), accountId, playerUuid, ip, "s-fast",
                now.plusSeconds(60), now.plusSeconds(600), null);
        repository.save(olderValid).join();
        repository.save(newerPending).join();

        assertEquals(newerPending.getId(), repository.findRestorableByPlayerUuid(playerUuid, ip).join().orElseThrow().getId());
        assertEquals(olderValid.getId(),
                repository.findRestorableByPlayerUuid(playerUuid, ip, Set.of(newerPending.getId())).join().orElseThrow().getId());
        assertTrue(repository.findRestorableByPlayerUuid(playerUuid, new byte[]{9, 9}, Set.of(newerPending.getId())).join().isEmpty());

        setAccountStatus(accountId, "LOCKED", now.plusSeconds(900).toString());
        assertEquals(olderValid.getId(),
                repository.findRestorableByPlayerUuid(playerUuid, ip, Set.of(newerPending.getId())).join().orElseThrow().getId());
        setAccountStatus(accountId, "LOCKED", null);
        assertTrue(repository.findRestorableByPlayerUuid(playerUuid, ip, Set.of(newerPending.getId())).join().isEmpty());
        setAccountStatus(accountId, "SUSPENDED", null);
        assertTrue(repository.findRestorableByPlayerUuid(playerUuid, ip, Set.of(newerPending.getId())).join().isEmpty());
    }

    @Test
    void deleteExpiredRetainsRecentRevokedTombstonesForCrossServerPollingAndPurgesOldOnes() {
        UUID playerUuid = UUID.randomUUID();
        Long accountId = new DatabaseAccountRepository(databaseManager).save(Account.createNew(
                playerUuid, "TombstoneUser", "tombstoneuser", "hash"), null).join().getId();
        Instant now = Instant.now();
        Session recentRevoked = new Session(UUID.randomUUID(), accountId, playerUuid, new byte[]{1}, "s1",
                now.minusSeconds(30), now.minusSeconds(1), now.minusSeconds(10));
        Session oldRevoked = new Session(UUID.randomUUID(), accountId, playerUuid, new byte[]{1}, "s1",
                now.minusSeconds(900), now.plusSeconds(600), now.minusSeconds(600));
        Session expired = new Session(UUID.randomUUID(), accountId, playerUuid, new byte[]{1}, "s1",
                now.minusSeconds(120), now.minusSeconds(60), null);
        repository.save(recentRevoked).join();
        repository.save(oldRevoked).join();
        repository.save(expired).join();

        repository.deleteExpired().join();

        assertEquals(Set.of(recentRevoked.getId()),
                repository.findSessionStates(List.of(recentRevoked.getId(), oldRevoked.getId(), expired.getId())).join().revoked());
    }
}
