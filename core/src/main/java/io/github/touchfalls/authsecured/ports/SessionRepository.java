package io.github.touchfalls.authsecured.ports;

import io.github.touchfalls.authsecured.domain.session.Session;

import java.time.Instant;
import java.util.Collection;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

public interface SessionRepository {
    long REVOKED_RETENTION_SECONDS = 300;
    CompletableFuture<Void> save(Session session);
    default CompletableFuture<Void> saveForDuration(Session session) { return save(session); }
    CompletableFuture<Optional<Session>> findActiveByPlayerUuid(UUID playerUuid);

    /**
     * The newest active session that may log the player in without a password: bound to
     * {@code ipHash} unless that is null, and never for a suspended or permanently locked account.
     * A timed lock from wrong passwords does not count: anyone can cause one in offline mode, and
     * it must not also log the owner out.
     */
    CompletableFuture<Optional<Session>> findRestorableByPlayerUuid(UUID playerUuid, byte[] ipHash);

    default CompletableFuture<Optional<Session>> findRestorableByPlayerUuid(UUID playerUuid, byte[] ipHash,
                                                                            Set<UUID> excludedSessionIds) {
        return findRestorableByPlayerUuid(playerUuid, ipHash);
    }

    /** Number of still-valid sessions of the account behind this player, across all servers. */
    CompletableFuture<Integer> countActiveByPlayerUuid(UUID playerUuid);
    CompletableFuture<Set<UUID>> findSavedSessionIds(UUID playerUuid);
    CompletableFuture<Set<UUID>> findSavedSessionIdsByAccount(long accountId);
    CompletableFuture<Optional<Long>> revokeSavedSessions(UUID playerUuid, Set<UUID> sessionIds);
    CompletableFuture<Optional<Long>> revokeSavedSessionsByAccount(long accountId, Set<UUID> sessionIds);

    /** Recheck a candidate after asynchronous restore work and before granting access. */
    CompletableFuture<Boolean> isRestorable(Session session);

    record SessionStates(Set<UUID> revoked, Set<UUID> missing, Instant checkedAt) {
        public SessionStates(Set<UUID> revoked, Set<UUID> missing) { this(revoked, missing, null); }
    }
    CompletableFuture<SessionStates> findSessionStates(Collection<UUID> sessionIds);

    record Summary(int count, Instant expiresAt) {}
    CompletableFuture<Summary> summary(UUID playerUuid);

    /** Only the session IDs in use by these connections may be renewed. */
    CompletableFuture<Void> extendActive(Collection<UUID> sessionIds, Instant expiresAt);
    default CompletableFuture<Void> extendActiveForDuration(Collection<UUID> sessionIds, long seconds) {
        return extendActive(sessionIds, Instant.now().plusSeconds(seconds));
    }
    CompletableFuture<Map<Long, Instant>> credentialTimes(Collection<Long> accountIds);
    CompletableFuture<Void> deleteExpired();
}
