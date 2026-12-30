package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.application.SessionService;
import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.ports.SessionRepository;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.*;

class SessionServiceTest {

    @Test
    void testSessionCreation() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        Mockito.when(repository.saveForDuration(Mockito.any())).thenReturn(CompletableFuture.completedFuture(null));
        Mockito.when(repository.findSavedSessionIds(Mockito.any())).thenReturn(CompletableFuture.completedFuture(Set.of()));

        SessionService sessionService = new SessionService(repository, true, 30);
        UUID playerUuid = UUID.randomUUID();

        Session session = sessionService.createSession(1L, playerUuid, "server1").join();
        assertNotNull(session);
        assertEquals(playerUuid, session.getPlayerUuid());

        Mockito.verify(repository).saveForDuration(Mockito.argThat(saved -> saved.getId().equals(session.getId())));
    }

    @Test
    void verifiesIpHashForPersistentSessions() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        byte[] expectedIpHash = {1, 2, 3};
        Session session = Session.create(1L, playerUuid, expectedIpHash, "server1", 60);
        Mockito.when(repository.findRestorableByPlayerUuid(Mockito.eq(playerUuid), Mockito.any()))
                .thenReturn(CompletableFuture.completedFuture(java.util.Optional.of(session)));

        SessionService service = new SessionService(repository, true, true, 60, true);

        assertTrue(service.isValidActiveSession(playerUuid, expectedIpHash).join());
        assertFalse(service.isValidActiveSession(playerUuid, new byte[]{9, 9, 9}).join());
    }

    @Test
    void missingIpDoesNotPersistAnIpBoundSession() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        Mockito.when(repository.findActiveByPlayerUuid(Mockito.any()))
                .thenReturn(CompletableFuture.completedFuture(java.util.Optional.empty()));
        SessionService service = new SessionService(repository, true, true, 60, true);
        UUID uuid = UUID.randomUUID();
        service.createSession(1L, uuid, null, "server").join();
        assertFalse(service.isValidActiveSession(uuid, null).join());
        Mockito.verify(repository, Mockito.never()).saveForDuration(Mockito.any());
    }

    @Test
    void nonPersistentSessionsStayInMemory() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        byte[] ipHash = {4, 5, 6};
        SessionService service = new SessionService(repository, true, false, 60, true);

        service.createSession(1L, playerUuid, ipHash, "server1").join();

        assertTrue(service.isValidActiveSession(playerUuid, ipHash).join());
        Mockito.verifyNoMoreInteractions(repository);
    }

    @Test
    void disabledSessionsNeverRestore() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        SessionService service = new SessionService(repository, false, true, 60, false);

        assertFalse(service.isValidActiveSession(UUID.randomUUID(), null).join());
        Mockito.verifyNoInteractions(repository);
    }

    @Test
    void logoutRevokesEveryPersistentSessionForTheAccountNotJustTheNewestOne() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        Long accountId = 7L;
        Mockito.when(repository.findSavedSessionIds(playerUuid)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.revokeSavedSessions(Mockito.eq(playerUuid), Mockito.any()))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(accountId)));

        SessionService service = new SessionService(repository, true, 30);
        Optional<Long> revoked = service.revokeActiveSessionForPlayer(playerUuid).join();

        assertEquals(Optional.of(accountId), revoked);
        Mockito.verify(repository).revokeSavedSessions(Mockito.eq(playerUuid), Mockito.anySet());
    }

    @Test
    void logoutWithNoActiveSessionDoesNothing() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        Mockito.when(repository.findSavedSessionIds(playerUuid)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.revokeSavedSessions(Mockito.eq(playerUuid), Mockito.any()))
                .thenReturn(CompletableFuture.completedFuture(Optional.empty()));

        SessionService service = new SessionService(repository, true, 30);
        Optional<Long> revoked = service.revokeActiveSessionForPlayer(playerUuid).join();

        assertTrue(revoked.isEmpty());
        Mockito.verify(repository).revokeSavedSessions(Mockito.eq(playerUuid), Mockito.anySet());
    }

    @Test
    void deferredRevocationBlocksAffectedSessionsButAllowsNewerSession() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        byte[] ipHash = {1, 2, 3};
        Mockito.when(repository.saveForDuration(Mockito.any())).thenReturn(CompletableFuture.completedFuture(null));
        Mockito.when(repository.findSavedSessionIdsByAccount(7L)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.revokeSavedSessionsByAccount(Mockito.eq(7L), Mockito.any()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db down")));

        SessionService service = new SessionService(repository, true, true, 300, true);
        Session affected = service.createSession(7L, playerUuid, ipHash, "server1").join();
        service.bind(affected);

        assertThrows(CompletionException.class, () -> service.revokeActiveSessionForPlayer(playerUuid).join());
        Mockito.verify(repository).revokeSavedSessionsByAccount(7L, Set.of(affected.getId()));
        Mockito.when(repository.findRestorableByPlayerUuid(Mockito.eq(playerUuid), Mockito.any(), Mockito.anySet()))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(affected)));
        assertFalse(service.isValidActiveSession(playerUuid, ipHash).join());

        Session newer = service.createSession(7L, playerUuid, ipHash, "server1").join();
        Mockito.when(repository.findRestorableByPlayerUuid(Mockito.eq(playerUuid), Mockito.any(), Mockito.anySet()))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(newer)));
        assertTrue(service.isValidActiveSession(playerUuid, ipHash).join());
    }

    @Test
    void retryPendingRevocationsRetriesAfterFailureDoesNotOverlapAndAuditsOnce() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        CompletableFuture<Optional<Long>> inFlight = new CompletableFuture<>();
        Mockito.when(repository.findSavedSessionIds(playerUuid)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.revokeSavedSessions(Mockito.eq(playerUuid), Mockito.any()))
                .thenReturn(
                        CompletableFuture.failedFuture(new IllegalStateException("db down")),
                        CompletableFuture.failedFuture(new IllegalStateException("still down")),
                        inFlight);

        SessionService service = new SessionService(repository, true, 30);
        assertThrows(CompletionException.class, () -> service.revokeActiveSessionForPlayer(playerUuid).join());

        List<Long> audited = new ArrayList<>();
        assertDoesNotThrow(() -> service.retryPendingRevocations(audited::add));
        assertTrue(audited.isEmpty());

        service.retryPendingRevocations(audited::add);
        service.retryPendingRevocations(audited::add);
        Mockito.verify(repository, Mockito.times(3)).revokeSavedSessions(Mockito.eq(playerUuid), Mockito.any());

        inFlight.complete(Optional.of(7L));
        assertEquals(List.of(7L), audited);
        service.retryPendingRevocations(audited::add);
        Mockito.verify(repository, Mockito.times(3)).revokeSavedSessions(Mockito.eq(playerUuid), Mockito.any());
    }

    @Test
    void concurrentNewerRevocationSurvivesOlderCompletion() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        CompletableFuture<Optional<Long>> first = new CompletableFuture<>();
        CompletableFuture<Optional<Long>> second = new CompletableFuture<>();
        Mockito.when(repository.findSavedSessionIds(playerUuid)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.revokeSavedSessions(Mockito.eq(playerUuid), Mockito.any()))
                .thenReturn(first, second, CompletableFuture.completedFuture(Optional.of(7L)));

        SessionService service = new SessionService(repository, true, 30);
        CompletableFuture<Optional<Long>> call1 = service.revokeActiveSessionForPlayer(playerUuid);
        CompletableFuture<Optional<Long>> call2 = service.revokeActiveSessionForPlayer(playerUuid);

        second.completeExceptionally(new IllegalStateException("db blip"));
        first.complete(Optional.empty());
        assertTrue(call1.join().isEmpty());
        assertThrows(CompletionException.class, call2::join);

        List<Long> audited = new ArrayList<>();
        service.retryPendingRevocations(audited::add);
        assertEquals(List.of(7L), audited);
        Mockito.verify(repository, Mockito.times(3)).revokeSavedSessions(Mockito.eq(playerUuid), Mockito.any());
    }

    @Test
    void revokeMarksOnlineSessionRevokedSoExtensionSkipsItWhileMonitoringCredentials() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        Instant passwordChangedAt = Instant.parse("2026-01-01T10:00:00Z");
        Mockito.when(repository.findSavedSessionIdsByAccount(7L)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.revokeSavedSessionsByAccount(Mockito.eq(7L), Mockito.any()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db down")));

        SessionService service = new SessionService(repository, true, true, 600, true);
        service.setExtendWhileOnline(true);
        Session bound = Session.create(7L, playerUuid, new byte[]{1}, "server1", 600)
                .withCredentials(passwordChangedAt, 0);
        service.bind(bound);
        assertEquals(passwordChangedAt, service.onlineCredentialTime(playerUuid));

        assertThrows(CompletionException.class, () -> service.revokeActiveSessionForPlayer(playerUuid).join());

        assertEquals(passwordChangedAt, service.onlineCredentialTime(playerUuid));
        service.extendActiveSessions(List.of(playerUuid)).join();
        Mockito.verify(repository, Mockito.never()).extendActiveForDuration(Mockito.any(), Mockito.anyLong());
    }

    @Test
    void discardSavedSessionRemovesOnlyMatchingSessionId() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        byte[] ipHash = {1, 2, 3};
        SessionService service = new SessionService(repository, true, false, 300, true);

        Session stale = service.createSession(1L, playerUuid, ipHash, "server1").join();
        Session newer = service.createSession(1L, playerUuid, ipHash, "server1").join();

        service.discardSavedSession(stale);
        assertTrue(service.isValidActiveSession(playerUuid, ipHash).join());

        service.discardSavedSession(newer);
        assertFalse(service.isValidActiveSession(playerUuid, ipHash).join());
    }

    @Test
    void runtimeTimeoutAffectsNewSessionsImmediately() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        Mockito.when(repository.saveForDuration(Mockito.any())).thenReturn(CompletableFuture.completedFuture(null));
        Mockito.when(repository.findSavedSessionIds(Mockito.any())).thenReturn(CompletableFuture.completedFuture(Set.of()));
        SessionService service = new SessionService(repository, true, true, 30, false);

        service.setTimeoutSeconds(120);
        Session session = service.createSession(1L, UUID.randomUUID(), "server1").join();

        assertEquals(120, service.getTimeoutSeconds());
        assertEquals(120, java.time.Duration.between(session.getCreatedAt(), session.getExpiresAt()).getSeconds());
        assertThrows(IllegalArgumentException.class, () -> service.setTimeoutSeconds(0));
        assertEquals(120, service.getTimeoutSeconds());
    }

    @Test
    void extendingPersistentSessionsMovesExpiryToNowPlusTimeout() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        Mockito.when(repository.extendActiveForDuration(Mockito.any(), Mockito.anyLong()))
                .thenReturn(CompletableFuture.completedFuture(null));
        SessionService service = new SessionService(repository, true, true, 600, true);
        service.setExtendWhileOnline(true);
        UUID playerUuid = UUID.randomUUID();

        Session active = Session.create(1L, playerUuid, "server", 600);
        service.bind(active);
        service.extendActiveSessions(List.of(playerUuid)).join();

        Mockito.verify(repository).extendActiveForDuration(List.of(active.getId()), 600);
    }

    @Test
    void sessionsAreNotExtendedUnlessEnabled() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        SessionService service = new SessionService(repository, true, true, 600, true);

        service.extendActiveSessions(List.of(UUID.randomUUID())).join();
        service.setExtendWhileOnline(true);
        service.extendActiveSessions(List.of()).join();

        Mockito.verify(repository, Mockito.never()).extendActiveForDuration(Mockito.any(), Mockito.anyLong());
    }

    @Test
    void extendingInMemorySessionsKeepsThemValidPastTheirOriginalExpiry() throws InterruptedException {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        SessionService service = new SessionService(repository, true, false, 1, false);
        service.setExtendWhileOnline(true);
        UUID playerUuid = UUID.randomUUID();
        Session original = service.createSession(1L, playerUuid, null, "server1").join();

        service.bind(original);
        service.setTimeoutSeconds(3_600);
        service.extendActiveSessions(List.of(playerUuid)).join();
        Thread.sleep(1_100);
        assertTrue(service.isValidActiveSession(playerUuid).join());

        service.revokeActiveSessionForPlayer(playerUuid).join();
        assertFalse(service.isValidActiveSession(playerUuid).join());
        Mockito.verify(repository, Mockito.never()).extendActiveForDuration(Mockito.any(), Mockito.anyLong());
    }

    @Test
    void activeSessionsReturnsCountAndExpiry() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID playerUuid = UUID.randomUUID();
        Session session = Session.create(1L, playerUuid, "server1", 1800);
        Mockito.when(repository.summary(playerUuid)).thenReturn(
                CompletableFuture.completedFuture(new SessionRepository.Summary(2, session.getExpiresAt())),
                CompletableFuture.completedFuture(new SessionRepository.Summary(0, null)));

        SessionService persistent = new SessionService(repository, true, true, 1800, false);
        SessionService.ActiveSessions active = persistent.getActiveSessions(playerUuid).join();
        assertEquals(2, active.count());
        assertEquals(session.getExpiresAt(), active.expiresAt());

        SessionService.ActiveSessions none = persistent.getActiveSessions(playerUuid).join();
        assertEquals(0, none.count());
        assertNull(none.expiresAt());

        SessionService disabled = new SessionService(repository, false, true, 1800, false);
        assertEquals(new SessionService.ActiveSessions(0, null), disabled.getActiveSessions(playerUuid).join());
    }

    @Test
    void readFailureUsesKnownIdsAndLateRestoreCannotForgetTheirRevocation() {
        SessionRepository repository = Mockito.mock(SessionRepository.class);
        UUID uuid = UUID.randomUUID();
        Session old = Session.create(7L, uuid, "server1", 300);
        Set<UUID> known = Set.of(old.getId(), UUID.randomUUID());
        Mockito.when(repository.findSavedSessionIdsByAccount(7L))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db down")));
        var inFlight = new CompletableFuture<Optional<Long>>();
        Mockito.when(repository.revokeSavedSessionsByAccount(7L, known)).thenReturn(inFlight);
        var delayedRestore = new CompletableFuture<Optional<Session>>();
        Mockito.when(repository.findRestorableByPlayerUuid(uuid, null, known)).thenReturn(delayedRestore);

        var service = new SessionService(repository, true, 30);
        service.bind(old.withObservedSavedSessions(known));
        assertThrows(CompletionException.class, () -> service.revokeActiveSessionForPlayer(uuid).join());
        var restore = service.isValidActiveSession(uuid);

        List<Long> audited = new ArrayList<>();
        service.retryPendingRevocations(audited::add);
        service.retryPendingRevocations(audited::add);
        Mockito.verify(repository).findSavedSessionIdsByAccount(7L);
        Mockito.verify(repository).revokeSavedSessionsByAccount(7L, known);
        inFlight.complete(Optional.of(7L));
        delayedRestore.complete(Optional.of(old));
        assertFalse(restore.join());
        assertEquals(List.of(7L), audited);
        service.retryPendingRevocations(audited::add);
        Mockito.verify(repository).revokeSavedSessionsByAccount(7L, known);
    }

    @Test
    void snapshotWaitsForEarlierSavesAndLaterSavesWaitForSnapshot() {
        var repository = Mockito.mock(SessionRepository.class);
        var uuid = UUID.randomUUID();
        var earlierSave = new CompletableFuture<Void>();
        var discovery = new CompletableFuture<Set<UUID>>();
        var saved = new ArrayList<UUID>();
        Mockito.when(repository.saveForDuration(Mockito.any())).thenAnswer(invocation -> {
            Session session = invocation.getArgument(0);
            saved.add(session.getId());
            return saved.size() == 1 ? earlierSave : CompletableFuture.completedFuture(null);
        });
        Mockito.when(repository.findSavedSessionIds(uuid)).thenReturn(discovery);
        Mockito.when(repository.revokeSavedSessions(Mockito.eq(uuid), Mockito.anySet()))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(1L)));

        var service = new SessionService(repository, true, 30);
        var first = service.createSession(1L, uuid, "server");
        var revoke = service.revokeActiveSessionForPlayer(uuid);
        var next = service.createSession(1L, uuid, "server");
        assertEquals(1, saved.size());
        Mockito.verify(repository, Mockito.never()).findSavedSessionIds(uuid);

        earlierSave.complete(null);
        assertEquals(1, saved.size());
        discovery.complete(Set.copyOf(saved));

        var oldId = first.join().getId();
        assertNotEquals(oldId, next.join().getId());
        revoke.join();
        Mockito.verify(repository).revokeSavedSessions(uuid, Set.of(oldId));
    }

    @Test
    void fallbackAlsoRevokesAnEarlierLocalSaveWhenTheDatabaseSnapshotFails() {
        var repository = Mockito.mock(SessionRepository.class);
        var uuid = UUID.randomUUID();
        var pendingSave = new CompletableFuture<Void>();
        Mockito.when(repository.saveForDuration(Mockito.any())).thenReturn(pendingSave);
        Mockito.when(repository.findSavedSessionIds(uuid))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db down")));
        Mockito.when(repository.revokeSavedSessions(Mockito.eq(uuid), Mockito.anySet()))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(1L)));

        var service = new SessionService(repository, true, 30);
        var saved = service.createSession(1L, uuid, "server");
        var revoke = service.revokeActiveSessionForPlayer(uuid);
        pendingSave.complete(null);
        UUID id = saved.join().getId();

        assertThrows(CompletionException.class, revoke::join);
        service.retryPendingRevocations(ignored -> { });
        Mockito.verify(repository).revokeSavedSessions(uuid, Set.of(id));
    }

    @Test
    void cancelledOperationGenerationPreventsLateSaveAndFreshGenerationSucceeds() {
        var repository = Mockito.mock(SessionRepository.class);
        var uuid = UUID.randomUUID();
        byte[] ip = {1, 2, 3};
        Mockito.when(repository.saveForDuration(Mockito.any())).thenReturn(CompletableFuture.completedFuture(null));
        Mockito.when(repository.findSavedSessionIds(uuid)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.findSavedSessionIdsByAccount(1L)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.revokeSavedSessions(Mockito.eq(uuid), Mockito.anySet()))
                .thenReturn(CompletableFuture.completedFuture(Optional.empty()));

        var persistent = new SessionService(repository, true, true, 300, true);
        Object staleGen = persistent.currentOperationGeneration(uuid);
        persistent.revokeActiveSessionForPlayer(uuid).join();

        assertNull(persistent.createSession(1L, uuid, ip, "server", Instant.now(), staleGen).join());
        Mockito.verify(repository, Mockito.never()).saveForDuration(Mockito.any());

        Object freshGen = persistent.currentOperationGeneration(uuid);
        Session saved = persistent.createSession(1L, uuid, ip, "server", Instant.now(), freshGen).join();
        assertNotNull(saved);
        Mockito.verify(repository, Mockito.times(1)).saveForDuration(Mockito.argThat(s -> s.getId().equals(saved.getId())));

        // Same invariant holds for non-persistent (in-memory) sessions.
        var volatileService = new SessionService(repository, true, false, 300, true);
        Object staleVolatileGen = volatileService.currentOperationGeneration(uuid);
        volatileService.revokeActiveSessionForPlayer(uuid).join();
        assertNull(volatileService.createSession(1L, uuid, ip, "server", Instant.now(), staleVolatileGen).join());
        assertFalse(volatileService.isValidActiveSession(uuid, ip).join());

        Object freshVolatileGen = volatileService.currentOperationGeneration(uuid);
        assertNotNull(volatileService.createSession(1L, uuid, ip, "server", Instant.now(), freshVolatileGen).join());
        assertTrue(volatileService.isValidActiveSession(uuid, ip).join());
    }

    @Test
    void inFlightSaveCancelledAfterStartingRevokesOnlyItsOwnIdAndDoesNotBlockNewLogin() {
        var repository = Mockito.mock(SessionRepository.class);
        var uuid = UUID.randomUUID();
        byte[] ip = {1, 2, 3};
        var inFlightSave = new CompletableFuture<Void>();
        List<Session> savedSessions = new ArrayList<>();
        Mockito.when(repository.saveForDuration(Mockito.any())).thenAnswer(invocation -> {
            Session s = invocation.getArgument(0);
            savedSessions.add(s);
            return savedSessions.size() == 1 ? inFlightSave : CompletableFuture.completedFuture(null);
        });
        Mockito.when(repository.findSavedSessionIdsByAccount(7L)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.revokeSavedSessionsByAccount(Mockito.eq(7L), Mockito.anySet()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db down")),
                        CompletableFuture.completedFuture(Optional.of(7L)));

        var service = new SessionService(repository, true, true, 300, true);
        Object staleGen = service.currentOperationGeneration(uuid);
        CompletableFuture<Session> staleCreate = service.createSession(7L, uuid, ip, "server", Instant.now(), staleGen);
        assertEquals(1, savedSessions.size());
        Session cancelled = savedSessions.get(0);

        // Cancel while save() is in flight, then complete save().
        service.invalidateOperationGeneration(uuid);
        inFlightSave.complete(null);
        assertNull(staleCreate.join());

        Mockito.verify(repository).revokeSavedSessionsByAccount(7L, Set.of(cancelled.getId()));

        // Cancelled session is blocked even while DB retry is pending, but a new login succeeds and restores.
        Object freshGen = service.currentOperationGeneration(uuid);
        Session fresh = service.createSession(7L, uuid, ip, "server", Instant.now(), freshGen).join();
        assertNotNull(fresh);

        Mockito.when(repository.findRestorableByPlayerUuid(uuid, ip, Set.of(cancelled.getId())))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(fresh)));
        assertTrue(service.isValidActiveSession(uuid, ip).join());

        // Retrying revokes only the cancelled session ID, never the new login's session.
        List<Long> audited = new ArrayList<>();
        service.retryPendingRevocations(audited::add);
        assertEquals(List.of(7L), audited);
        Mockito.verify(repository, Mockito.times(2)).revokeSavedSessionsByAccount(7L, Set.of(cancelled.getId()));
    }

    @Test
    void checkOnlineCredentialsDetectsRemoteRevocationWithoutAffectingLocallyRevokedSession() {
        var repository = Mockito.mock(SessionRepository.class);
        UUID remotePlayer = UUID.randomUUID();
        UUID localRevoker = UUID.randomUUID();
        Instant t1 = Instant.parse("2026-01-01T10:00:00Z");
        Instant t2 = Instant.parse("2026-01-01T11:00:00Z");
        Session remoteSession = Session.create(10L, remotePlayer, new byte[]{1}, "s1", 600).withCredentials(t1, 0);
        Session localSession = Session.create(20L, localRevoker, new byte[]{2}, "s1", 600).withCredentials(t2, 0);

        Mockito.when(repository.findSavedSessionIdsByAccount(20L))
                .thenReturn(CompletableFuture.completedFuture(Set.of(localSession.getId())));
        Mockito.when(repository.revokeSavedSessionsByAccount(20L, Set.of(localSession.getId())))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(20L)));
        Mockito.when(repository.credentialTimes(Mockito.anyCollection()))
                .thenReturn(CompletableFuture.completedFuture(java.util.Map.of(10L, t1, 20L, t2)));
        Mockito.when(repository.findSessionStates(Mockito.eq(List.of(remoteSession.getId()))))
                .thenReturn(CompletableFuture.completedFuture(new SessionRepository.SessionStates(Set.of(remoteSession.getId()), Set.of())));

        var service = new SessionService(repository, true, true, 600, true);
        service.bind(remoteSession);
        service.bind(localSession);
        // Simulate local /sessions revoke on localRevoker: keeps connection online with revokedAt != null.
        service.revokeActiveSessionForPlayer(localRevoker).join();

        List<Session> stale = new ArrayList<>();
        service.checkOnlineCredentials(stale::add).join();
        assertEquals(List.of(remoteSession), stale);

        // Local revoker is still monitored for password changes / deletion.
        service.unbindIfCurrent(remoteSession);
        Mockito.when(repository.credentialTimes(Mockito.anyCollection()))
                .thenReturn(CompletableFuture.completedFuture(java.util.Map.of(20L, t2.plusSeconds(5))));
        stale.clear();
        service.checkOnlineCredentials(stale::add).join();
        assertEquals(1, stale.size());
        assertEquals(localSession.getId(), stale.get(0).getId());
    }

    @Test
    void databaseClockDetectsPollingGapWhenLocalMonotonicClockDidNotAdvance() {
        var repository = Mockito.mock(SessionRepository.class);
        UUID player = UUID.randomUUID();
        Instant credentialTime = Instant.parse("2026-01-01T10:00:00Z");
        Instant databaseTime = Instant.parse("2026-01-01T11:00:00Z");
        Session session = Session.create(10L, player, new byte[]{1}, "server", 600).withCredentials(credentialTime, 0);
        Mockito.when(repository.credentialTimes(Mockito.anyCollection()))
                .thenReturn(CompletableFuture.completedFuture(java.util.Map.of(10L, credentialTime)));
        Mockito.when(repository.findSessionStates(Mockito.anyCollection())).thenReturn(
                CompletableFuture.completedFuture(new SessionRepository.SessionStates(Set.of(), Set.of(), databaseTime)),
                CompletableFuture.completedFuture(new SessionRepository.SessionStates(Set.of(), Set.of(session.getId()), databaseTime.plusSeconds(301))));
        var service = new SessionService(repository, true, true, 600, true);
        service.bind(session);
        List<Session> stale = new ArrayList<>();
        service.checkOnlineCredentials(stale::add).join();
        service.checkOnlineCredentials(stale::add).join();
        assertEquals(List.of(session), stale);
    }

    @Test
    void accountScopedRevocationAndDeferredRetryDoNotAffectRecreatedAccountWithSameUuid() {
        var repository = Mockito.mock(SessionRepository.class);
        UUID sharedUuid = UUID.randomUUID();
        byte[] ip = {1, 2, 3};
        var discovery1 = new CompletableFuture<Set<UUID>>();
        Mockito.when(repository.saveForDuration(Mockito.any())).thenReturn(CompletableFuture.completedFuture(null));
        Mockito.when(repository.findSavedSessionIdsByAccount(1L)).thenReturn(discovery1);
        Mockito.when(repository.findSavedSessionIdsByAccount(2L)).thenReturn(CompletableFuture.completedFuture(Set.of()));
        Mockito.when(repository.revokeSavedSessionsByAccount(Mockito.eq(1L), Mockito.anySet()))
                .thenReturn(CompletableFuture.completedFuture(Optional.empty()));

        var service = new SessionService(repository, true, true, 300, true);
        Session oldAccountSession = Session.create(1L, sharedUuid, ip, "server1", 300);
        service.bind(oldAccountSession);

        // Delayed /logout bound to Account #1 starts while DB snapshot is pending.
        CompletableFuture<Optional<Long>> delayedLogout = service.revokeActiveSessionForPlayer(sharedUuid);

        // Account #1 was deleted and Account #2 (same UUID) logs in: must not wait on Account #1's snapshot.
        Session recreatedSession = service.createSession(2L, sharedUuid, ip, "server1", Instant.now()).join();
        assertNotNull(recreatedSession);
        Mockito.when(repository.findRestorableByPlayerUuid(sharedUuid, ip, Set.of(oldAccountSession.getId())))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(recreatedSession)));
        assertTrue(service.isValidActiveSession(sharedUuid, ip).join());

        // Account #1 snapshot fails (DB down) and enters deferred retry -> Account #2 STILL restores.
        discovery1.completeExceptionally(new IllegalStateException("db down"));
        assertThrows(CompletionException.class, delayedLogout::join);
        assertTrue(service.isValidActiveSession(sharedUuid, ip).join());

        // Deferred retry targets Account #1 only (returns empty because Account #1 is deleted) and leaves Account #2 untouched.
        List<Long> audited = new ArrayList<>();
        service.retryPendingRevocations(audited::add);
        assertTrue(audited.isEmpty());
        Mockito.verify(repository).revokeSavedSessionsByAccount(1L, Set.of(oldAccountSession.getId()));
        Mockito.verify(repository, Mockito.never()).revokeSavedSessions(Mockito.any(), Mockito.any());
        Mockito.verify(repository, Mockito.never()).revokeSavedSessionsByAccount(Mockito.eq(2L), Mockito.any());

        // Non-persistent mode also scopes revocation to the bound accountId.
        var volatileService = new SessionService(repository, true, false, 300, true);
        volatileService.bind(oldAccountSession);
        volatileService.createSession(2L, sharedUuid, ip, "server1").join();
        assertTrue(volatileService.revokeActiveSessionForPlayer(sharedUuid).join().isEmpty());
        assertTrue(volatileService.isValidActiveSession(sharedUuid, ip).join());
    }

    @Test
    void findValidSessionExcludesPendingRevocationIdsSoSameIpValidSessionRestores() {
        var repository = Mockito.mock(SessionRepository.class);
        UUID uuid = UUID.randomUUID();
        byte[] ip = {4, 4, 4};
        Instant now = Instant.now();
        Session pendingClockSkew = Session.create(7L, uuid, ip, "fast-server", now.plusSeconds(30), 600);
        Session validOlder = Session.create(7L, uuid, ip, "slow-server", now.minusSeconds(30), 600);

        Mockito.when(repository.findSavedSessionIdsByAccount(7L))
                .thenReturn(CompletableFuture.completedFuture(Set.of(pendingClockSkew.getId())));
        Mockito.when(repository.revokeSavedSessionsByAccount(7L, Set.of(pendingClockSkew.getId())))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db down")));
        Mockito.when(repository.findRestorableByPlayerUuid(uuid, ip, Set.of(pendingClockSkew.getId())))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(validOlder)));

        var service = new SessionService(repository, true, true, 600, true);
        service.bind(pendingClockSkew);
        assertThrows(CompletionException.class, () -> service.revokeActiveSessionForPlayer(uuid).join());

        assertTrue(service.isValidActiveSession(uuid, ip).join());
        Mockito.verify(repository).findRestorableByPlayerUuid(uuid, ip, Set.of(pendingClockSkew.getId()));
    }
}
