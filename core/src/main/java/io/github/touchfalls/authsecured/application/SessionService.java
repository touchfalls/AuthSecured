package io.github.touchfalls.authsecured.application;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.ports.SessionRepository;

import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.HashSet;
import java.util.HashMap;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

public class SessionService {

    private final SessionRepository sessionRepository;
    private final boolean enabled;
    private final boolean persistent;
    private final AtomicLong timeoutSeconds;
    private final boolean verifyIp;
    private volatile boolean extendWhileOnline;
    private final Map<UUID, Session> online = new ConcurrentHashMap<>();
    private final Map<UUID, Session> volatileSessions = new ConcurrentHashMap<>();
    private volatile long lastCredentialCheckNanos = System.nanoTime();
    private volatile boolean credentialCheckFailed;
    private volatile Instant lastCredentialDatabaseCheck;
    private volatile Set<UUID> knownMissingSessions = Set.of();
    private volatile Set<UUID> checkedSessions = Set.of();

    private static final Object ANY_ACCOUNT = new Object();

    private final Map<UUID, Object> operationGenerations = new ConcurrentHashMap<>();
    // shortcut: unbounded in-memory map during DB outages (only failed logouts/revokes enter it and retry clears them), add a durable spool if outages span thousands of distinct logouts.
    private final Map<UUID, Map<Object, PendingRevocation>> pendingRevocations = new ConcurrentHashMap<>();
    private final Map<WriteKey, SessionWrites> sessionWrites = new HashMap<>();
    private record WriteKey(UUID playerUuid, Object accountScope) { }
    private record SessionWrites(Set<UUID> ids, CompletableFuture<Void> complete) { }
    private static final class PendingRevocation {
        private final Long accountId;
        private volatile Set<UUID> ids;
        private volatile boolean discovering;
        private volatile boolean discoveryFailed;
        private final AtomicBoolean running = new AtomicBoolean(true);
        private final CompletableFuture<Void> snapshotReady;
        private final CompletableFuture<Set<UUID>> previousIds;

        PendingRevocation(Long accountId, Set<UUID> ids, PendingRevocation previous) {
            this.accountId = accountId;
            this.ids = ids;
            this.discovering = true;
            this.snapshotReady = new CompletableFuture<>();
            previousIds = previous == null ? CompletableFuture.completedFuture(Set.of())
                    : previous.snapshotReady.thenApply(v -> previous.ids);
        }

        private PendingRevocation(Long accountId, UUID singleSessionId) {
            this.accountId = accountId;
            this.ids = Set.of(singleSessionId);
            this.discovering = false;
            this.snapshotReady = CompletableFuture.completedFuture(null);
            this.previousIds = CompletableFuture.completedFuture(Set.of());
        }

        static PendingRevocation single(Long accountId, UUID sessionId) {
            return new PendingRevocation(accountId, sessionId);
        }

        boolean matchesAccount(Long targetAccountId) {
            return accountId == null || targetAccountId == null || accountId.equals(targetAccountId);
        }

        boolean blocks(Session session) {
            if (!matchesAccount(session.getAccountId())) return false;
            return discovering || discoveryFailed || ids.contains(session.getId());
        }

        void discovered(Set<UUID> inherited, Set<UUID> additional, boolean failed) {
            var combined = new HashSet<>(ids);
            combined.addAll(inherited);
            combined.addAll(additional);
            ids = Set.copyOf(combined);
            discoveryFailed = failed;
            discovering = false;
        }
    }

    public SessionService(SessionRepository sessionRepository, boolean persistent, long timeoutMinutes) {
        this(sessionRepository, true, persistent, timeoutMinutes * 60L, false);
    }

    public SessionService(SessionRepository sessionRepository, boolean enabled, boolean persistent, long timeoutSeconds, boolean verifyIp) {
        this.sessionRepository = sessionRepository;
        this.enabled = enabled;
        this.persistent = persistent;
        this.timeoutSeconds = new AtomicLong(validateTimeout(timeoutSeconds));
        this.verifyIp = verifyIp;
    }

    /** @deprecated Supply an IP hash explicitly when IP verification is enabled. */
    @Deprecated
    public CompletableFuture<Session> createSession(Long accountId, UUID playerUuid, String serverId) {
        return createSession(accountId, playerUuid, null, serverId);
    }

    public CompletableFuture<Session> createSession(Long accountId, UUID playerUuid, byte[] ipHash,
                                                    String serverId) {
        return createSession(accountId, playerUuid, ipHash, serverId, null);
    }

    public Object currentOperationGeneration(UUID playerUuid) {
        return playerUuid == null ? null : operationGenerations.computeIfAbsent(playerUuid, ignored -> new Object());
    }

    public boolean isOperationCurrent(UUID playerUuid, Object generation) {
        return generation == null || (playerUuid != null && generation == operationGenerations.get(playerUuid));
    }

    public void invalidateOperationGeneration(UUID playerUuid) {
        if (playerUuid != null) operationGenerations.remove(playerUuid);
    }

    public CompletableFuture<Session> createSession(Long accountId, UUID playerUuid, byte[] ipHash,
                                                    String serverId, Instant passwordChangedAt) {
        return createSession(accountId, playerUuid, ipHash, serverId, passwordChangedAt, null);
    }

    public CompletableFuture<Session> createSession(Long accountId, UUID playerUuid, byte[] ipHash,
                                                    String serverId, Instant passwordChangedAt,
                                                    Object operationGeneration) {
        if (!isOperationCurrent(playerUuid, operationGeneration)) {
            return CompletableFuture.completedFuture(null);
        }
        Session session = Session.create(accountId, playerUuid, ipHash, serverId, timeoutSeconds.get())
                .withCredentials(passwordChangedAt, 0);
        if (!enabled) {
            return CompletableFuture.completedFuture(session);
        }
        if (verifyIp && (ipHash == null || ipHash.length == 0)) {
            return CompletableFuture.completedFuture(session);
        }
        if (!persistent) {
            synchronized (sessionWrites) {
                if (!isOperationCurrent(playerUuid, operationGeneration)) {
                    return CompletableFuture.completedFuture(null);
                }
                volatileSessions.put(playerUuid, session);
            }
            return CompletableFuture.completedFuture(session);
        }
        return saveInOrder(session, operationGeneration).thenCompose(saved -> {
            if (!saved) {
                return CompletableFuture.completedFuture(null);
            }
            if (!isOperationCurrent(playerUuid, operationGeneration)) {
                return revokeCancelledSession(session).thenApply(v -> null);
            }
            return observeSavedSessions(session).thenCompose(observed -> {
                if (!isOperationCurrent(playerUuid, operationGeneration)) {
                    return revokeCancelledSession(observed).thenApply(v -> null);
                }
                return CompletableFuture.completedFuture(observed);
            });
        });
    }

    private CompletableFuture<Boolean> saveInOrder(Session session, Object operationGeneration) {
        UUID uuid = session.getPlayerUuid();
        WriteKey key = new WriteKey(uuid, session.getAccountId() != null ? session.getAccountId() : ANY_ACCOUNT);
        synchronized (sessionWrites) {
            if (!isOperationCurrent(uuid, operationGeneration)) {
                return CompletableFuture.completedFuture(false);
            }
            CompletableFuture<Void> ready = pendingSnapshotBarrier(uuid, session.getAccountId());
            CompletableFuture<Boolean> write = ready.thenCompose(v -> {
                if (!isOperationCurrent(uuid, operationGeneration)) {
                    return CompletableFuture.completedFuture(false);
                }
                return databaseRequest(() -> sessionRepository.saveForDuration(session)).thenApply(ignored -> true);
            });
            CompletableFuture<Void> writeDone = write.thenApply(ignored -> null);
            var prior = sessionWrites.get(key);
            var all = prior == null ? writeDone : CompletableFuture.allOf(prior.complete(), writeDone);
            var ids = prior == null ? new HashSet<UUID>() : new HashSet<>(prior.ids());
            ids.add(session.getId());
            var tracked = new SessionWrites(Set.copyOf(ids), all);
            sessionWrites.put(key, tracked);
            all.whenComplete((v, error) -> {
                synchronized (sessionWrites) {
                    sessionWrites.remove(key, tracked);
                }
            });
            return write;
        }
    }

    private CompletableFuture<Void> pendingSnapshotBarrier(UUID uuid, Long accountId) {
        List<CompletableFuture<Void>> barriers = new ArrayList<>();
        for (PendingRevocation pending : activePending(uuid)) {
            if (pending.matchesAccount(accountId) && !pending.snapshotReady.isDone()) {
                barriers.add(pending.snapshotReady);
            }
        }
        if (barriers.isEmpty()) return CompletableFuture.completedFuture(null);
        return barriers.size() == 1 ? barriers.get(0) : CompletableFuture.allOf(barriers.toArray(CompletableFuture[]::new));
    }

    public CompletableFuture<Boolean> isValidActiveSession(UUID playerUuid) {
        return isValidActiveSession(playerUuid, null);
    }

    public CompletableFuture<Boolean> isValidActiveSession(UUID playerUuid, byte[] playerIpHash) {
        return findValidSession(playerUuid, playerIpHash).thenApply(Optional::isPresent);
    }

    CompletableFuture<Optional<Session>> findValidSession(UUID playerUuid, byte[] playerIpHash) {
        if (!enabled || (verifyIp && (playerIpHash == null || playerIpHash.length == 0))) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        List<PendingRevocation> before = activePending(playerUuid);
        Set<UUID> excludedIds = new HashSet<>();
        for (PendingRevocation pending : before) {
            excludedIds.addAll(pending.ids);
        }
        CompletableFuture<Optional<Session>> found;
        if (!persistent) {
            found = CompletableFuture.completedFuture(Optional.ofNullable(volatileSessions.get(playerUuid)));
        } else if (excludedIds.isEmpty()) {
            found = sessionRepository.findRestorableByPlayerUuid(playerUuid, verifyIp ? playerIpHash : null);
        } else {
            found = sessionRepository.findRestorableByPlayerUuid(playerUuid, verifyIp ? playerIpHash : null, Set.copyOf(excludedIds));
        }
        return found.thenApply(opt -> opt.filter(session -> !isBlocked(before, session)
                && canRestoreLocally(session) && isValid(session, playerIpHash)));
    }

    boolean canRestoreLocally(Session session) {
        return !isBlocked(activePending(session.getPlayerUuid()), session);
    }

    private static boolean isBlocked(List<PendingRevocation> pendingList, Session session) {
        for (PendingRevocation pending : pendingList) {
            if (pending.blocks(session)) return true;
        }
        return false;
    }

    CompletableFuture<Session> observeSavedSessions(Session session) {
        return databaseRequest(() -> session.getAccountId() != null
                ? sessionRepository.findSavedSessionIdsByAccount(session.getAccountId())
                : sessionRepository.findSavedSessionIds(session.getPlayerUuid()))
                .thenApply(session::withObservedSavedSessions).exceptionally(error -> session);
    }

    CompletableFuture<Boolean> confirmRestore(Session session) {
        if (!canRestoreLocally(session)) return CompletableFuture.completedFuture(false);
        if (!persistent) {
            Session saved = volatileSessions.get(session.getPlayerUuid());
            return CompletableFuture.completedFuture(saved != null && saved.getId().equals(session.getId())
                    && saved.isValid(Instant.now()));
        }
        List<PendingRevocation> before = activePending(session.getPlayerUuid());
        return sessionRepository.isRestorable(session).thenApply(valid -> valid
                && !isBlocked(before, session) && canRestoreLocally(session));
    }

    public record ActiveSessions(int count, Instant expiresAt) { }

    public CompletableFuture<Integer> countActiveSessions(UUID playerUuid) {
        if (!enabled) {
            return CompletableFuture.completedFuture(0);
        }
        if (!persistent) {
            Session session = volatileSessions.get(playerUuid);
            return CompletableFuture.completedFuture(session != null && session.isValid(Instant.now()) ? 1 : 0);
        }
        return sessionRepository.countActiveByPlayerUuid(playerUuid);
    }

    /** Count of active sessions and expiry time of the newest active session (null when none). */
    public CompletableFuture<ActiveSessions> getActiveSessions(UUID playerUuid) {
        if (!enabled) {
            return CompletableFuture.completedFuture(new ActiveSessions(0, null));
        }
        if (!persistent) {
            Session session = volatileSessions.get(playerUuid);
            return CompletableFuture.completedFuture(session != null && session.isValid(Instant.now())
                    ? new ActiveSessions(1, session.getExpiresAt())
                    : new ActiveSessions(0, null));
        }
        return sessionRepository.summary(playerUuid).thenApply(row -> new ActiveSessions(row.count(), row.expiresAt()));
    }

    public void bind(Session session) {
        online.put(session.getPlayerUuid(), session);
    }

    public void forget(UUID uuid) {
        online.remove(uuid);
    }

    public Instant onlineCredentialTime(UUID uuid) {
        Session session = uuid == null ? null : online.get(uuid);
        return session == null ? null : session.getPasswordChangedAt();
    }

    void passwordChanged(UUID uuid, Long accountId, Instant previous, Instant now) {
        // Keep monitoring the current player even though the saved session was revoked.
        online.computeIfPresent(uuid, (key, session) -> Objects.equals(accountId, session.getAccountId())
                && previous.equals(session.getPasswordChangedAt())
                ? session.revokedByPasswordChange(now) : session);
    }

    public void forgetSaved(UUID uuid, Long accountId) {
        volatileSessions.computeIfPresent(uuid, (key, session) -> accountId.equals(session.getAccountId()) ? null : session);
    }

    void forgetSaved(Account account) {
        volatileSessions.computeIfPresent(account.getUuid(), (key, session) ->
                account.getId().equals(session.getAccountId()) && (session.getPasswordChangedAt() == null
                        || !session.getPasswordChangedAt().isAfter(account.getPasswordChangedAt())) ? null : session);
    }

    public void discardSavedSession(Session invalid) {
        volatileSessions.computeIfPresent(invalid.getPlayerUuid(),
                (uuid, current) -> current.getId().equals(invalid.getId()) ? null : current);
    }

    /** Compare a snapshot so a delayed query can never revoke a newer login. */
    public CompletableFuture<Void> checkOnlineCredentials(java.util.function.Consumer<Session> stale) {
        long checkStarted = System.nanoTime();
        var snapshot = java.util.List.copyOf(online.values());
        if (snapshot.isEmpty()) {
            lastCredentialCheckNanos = checkStarted;
            credentialCheckFailed = false;
            lastCredentialDatabaseCheck = null;
            knownMissingSessions = Set.of();
            checkedSessions = Set.of();
            return CompletableFuture.completedFuture(null);
        }
        List<Long> accountIds = snapshot.stream().map(Session::getAccountId).filter(Objects::nonNull).distinct().toList();
        CompletableFuture<Map<Long, Instant>> timesFuture = accountIds.isEmpty()
                ? CompletableFuture.completedFuture(Map.of())
                : sessionRepository.credentialTimes(accountIds);
        List<UUID> activeSessionIds = enabled && persistent
                ? snapshot.stream().filter(s -> s.getRevokedAt() == null).map(Session::getId).toList()
                : List.of();
        CompletableFuture<SessionRepository.SessionStates> statesFuture = activeSessionIds.isEmpty()
                ? CompletableFuture.completedFuture(new SessionRepository.SessionStates(Set.of(), Set.of()))
                : sessionRepository.findSessionStates(activeSessionIds);
        return timesFuture.thenCombine(statesFuture, (times, states) -> {
            boolean uncertain = credentialCheckFailed
                    || System.nanoTime() - lastCredentialCheckNanos
                    >= java.util.concurrent.TimeUnit.SECONDS.toNanos(SessionRepository.REVOKED_RETENTION_SECONDS)
                    || (states.checkedAt() != null && lastCredentialDatabaseCheck != null
                    && !states.checkedAt().isBefore(lastCredentialDatabaseCheck.plusSeconds(SessionRepository.REVOKED_RETENTION_SECONDS)));
            // Only a missing row observed between uninterrupted checks is known to have expired normally.
            Set<UUID> missing = new HashSet<>(states.missing());
            missing.removeAll(knownMissingSessions);
            for (Session session : snapshot) {
                boolean credentialsStale = session.getPasswordChangedAt() == null
                        || !session.getPasswordChangedAt().equals(times.get(session.getAccountId()));
                boolean remotelyRevoked = session.getRevokedAt() == null
                        && (states.revoked().contains(session.getId()) || (missing.contains(session.getId())
                        && (uncertain || !checkedSessions.contains(session.getId()))));
                if (credentialsStale || remotelyRevoked) {
                    stale.accept(session);
                }
            }
            Set<UUID> safeMissing = new HashSet<>(states.missing());
            if (uncertain) safeMissing.retainAll(knownMissingSessions);
            else safeMissing.retainAll(checkedSessions);
            knownMissingSessions = Set.copyOf(safeMissing);
            Set<UUID> checked = new HashSet<>(activeSessionIds);
            missing.removeAll(safeMissing);
            checked.removeAll(missing);
            checkedSessions = Set.copyOf(checked);
            lastCredentialDatabaseCheck = states.checkedAt();
            return (Void) null;
        }).whenComplete((ignored, error) -> {
            if (error == null) {
                lastCredentialCheckNanos = checkStarted;
                credentialCheckFailed = false;
            } else {
                credentialCheckFailed = true;
            }
        });
    }

    public boolean unbindIfCurrent(Session session) {
        return online.remove(session.getPlayerUuid(), session);
    }

    static final class RevocationSnapshotUnavailable extends RuntimeException {
        RevocationSnapshotUnavailable(Throwable cause) {
            super(cause);
        }
    }

    /** Revokes only this cancelled session so an invalidated login never leaves a live row behind. */
    public CompletableFuture<Void> revokeCancelledSession(Session session) {
        if (session == null || !enabled) {
            return CompletableFuture.completedFuture(null);
        }
        if (!persistent) {
            discardSavedSession(session);
            return CompletableFuture.completedFuture(null);
        }
        UUID uuid = session.getPlayerUuid();
        UUID sessionId = session.getId();
        PendingRevocation request = putPending(uuid, sessionId,
                previous -> PendingRevocation.single(session.getAccountId(), sessionId));
        return revoke(uuid, sessionId, request).handle((ignored, error) -> null);
    }

    /** Snapshot database IDs once. Retrying a failed write must never select fresh sessions. */
    public CompletableFuture<Optional<Long>> revokeActiveSessionForPlayer(UUID playerUuid) {
        Session bound = online.get(playerUuid);
        if (bound != null) online.replace(playerUuid, bound, bound.withRevokedAt(Instant.now()));
        Long accountId = bound == null ? null : bound.getAccountId();
        if (!persistent) {
            synchronized (sessionWrites) {
                invalidateOperationGeneration(playerUuid);
                Session saved = volatileSessions.get(playerUuid);
                if (saved != null && (accountId == null || accountId.equals(saved.getAccountId()))) {
                    volatileSessions.remove(playerUuid, saved);
                    return CompletableFuture.completedFuture(saved.isValid(Instant.now())
                            ? Optional.ofNullable(saved.getAccountId()) : Optional.empty());
                }
            }
            return CompletableFuture.completedFuture(Optional.empty());
        }
        Object scopeKey = accountId != null ? accountId : ANY_ACCOUNT;
        PendingRevocation request;
        CompletableFuture<Void> writesBefore;
        synchronized (sessionWrites) {
            invalidateOperationGeneration(playerUuid);
            List<CompletableFuture<Void>> priorCompletions = new ArrayList<>();
            var known = bound == null ? new HashSet<UUID>() : new HashSet<>(bound.getObservedSavedSessions());
            for (var entry : sessionWrites.entrySet()) {
                WriteKey key = entry.getKey();
                if (!key.playerUuid().equals(playerUuid)) continue;
                if (accountId == null || key.accountScope() == ANY_ACCOUNT || accountId.equals(key.accountScope())) {
                    priorCompletions.add(entry.getValue().complete());
                    known.addAll(entry.getValue().ids());
                }
            }
            writesBefore = priorCompletions.isEmpty()
                    ? CompletableFuture.completedFuture(null)
                    : CompletableFuture.allOf(priorCompletions.toArray(CompletableFuture[]::new));
            Set<UUID> knownSnapshot = Set.copyOf(known);
            request = putPending(playerUuid, scopeKey,
                    previous -> new PendingRevocation(accountId, knownSnapshot, previous));
        }
        // Earlier saves must be visible to the snapshot. Later saves wait only for discovery.
        return writesBefore.handle((v, error) -> null).thenCompose(v -> request.previousIds).thenCompose(inherited ->
                databaseRequest(() -> accountId != null
                        ? sessionRepository.findSavedSessionIdsByAccount(accountId)
                        : sessionRepository.findSavedSessionIds(playerUuid)).handle((ids, error) -> {
                    request.discovered(inherited, error == null && ids != null ? ids : Set.of(), error != null);
                    request.snapshotReady.complete(null);
                    if (error != null) {
                        request.running.set(false);
                        throw new RevocationSnapshotUnavailable(error);
                    }
                    return ids;
                })).thenCompose(ids -> revoke(playerUuid, scopeKey, request));
    }

    private CompletableFuture<Optional<Long>> revoke(UUID uuid, Object scopeKey, PendingRevocation request) {
        return databaseRequest(() -> request.accountId != null
                ? sessionRepository.revokeSavedSessionsByAccount(request.accountId, request.ids)
                : sessionRepository.revokeSavedSessions(uuid, request.ids)).whenComplete((id, error) -> {
            if (error == null) removePending(uuid, scopeKey, request);
            else request.running.set(false);
        });
    }

    private PendingRevocation putPending(UUID uuid, Object key, Function<PendingRevocation, PendingRevocation> factory) {
        PendingRevocation[] created = new PendingRevocation[1];
        pendingRevocations.compute(uuid, (u, bucket) -> {
            Map<Object, PendingRevocation> map = bucket == null ? new ConcurrentHashMap<>() : bucket;
            created[0] = map.compute(key, (k, previous) -> factory.apply(previous));
            return map;
        });
        return created[0];
    }

    private void removePending(UUID uuid, Object key, PendingRevocation request) {
        pendingRevocations.computeIfPresent(uuid, (u, bucket) -> {
            bucket.remove(key, request);
            return bucket.isEmpty() ? null : bucket;
        });
    }

    private List<PendingRevocation> activePending(UUID uuid) {
        Map<Object, PendingRevocation> bucket = pendingRevocations.get(uuid);
        return bucket == null || bucket.isEmpty() ? List.of() : List.copyOf(bucket.values());
    }

    private static <T> CompletableFuture<T> databaseRequest(Supplier<CompletableFuture<T>> request) {
        try {
            CompletableFuture<T> future = request.get();
            return future == null ? CompletableFuture.failedFuture(new IllegalStateException("Repository returned null")) : future;
        } catch (RuntimeException error) {
            return CompletableFuture.failedFuture(error);
        }
    }

    public void retryPendingRevocations(Consumer<Long> revoked) {
        int remaining = 16;
        for (var outer : pendingRevocations.entrySet()) {
            UUID uuid = outer.getKey();
            for (var inner : outer.getValue().entrySet()) {
                if (remaining <= 0) return;
                Object scopeKey = inner.getKey();
                PendingRevocation request = inner.getValue();
                if (!request.running.get() && outer.getValue().get(scopeKey) == request
                        && request.running.compareAndSet(false, true)) {
                    remaining--;
                    revoke(uuid, scopeKey, request)
                            .thenAccept(id -> id.ifPresent(revoked))
                            .exceptionally(ignored -> null);
                }
            }
        }
    }

    /**
     * Keeps the sessions of players who are still online from expiring: their expiry moves to
     * now plus the session timeout, so the lifetime counts from when they leave instead of
     * from login. Only takes effect when {@code session.extend-while-online} is enabled.
     */
    public CompletableFuture<Void> extendActiveSessions(Collection<UUID> playerUuids) {
        if (!enabled || !extendWhileOnline || playerUuids == null || playerUuids.isEmpty()) {
            return CompletableFuture.completedFuture(null);
        }
        Instant expiresAt = Instant.now().plusSeconds(timeoutSeconds.get());
        if (!persistent) {
            Instant now = Instant.now();
            for (UUID playerUuid : playerUuids) {
                Session current = online.get(playerUuid);
                if (current == null) continue;
                volatileSessions.computeIfPresent(playerUuid, (uuid, session) ->
                        session.isValid(now) && current.getId().equals(session.getId())
                                ? session.withExpiresAt(expiresAt) : session);
            }
            return CompletableFuture.completedFuture(null);
        }
        var ids = playerUuids.stream().map(online::get).filter(Objects::nonNull)
                .filter(session -> session.getRevokedAt() == null).map(Session::getId).toList();
        return ids.isEmpty() ? CompletableFuture.completedFuture(null)
                : sessionRepository.extendActiveForDuration(ids, timeoutSeconds.get());
    }

    public CompletableFuture<Void> cleanupExpiredSessions() {
        if (!persistent) {
            Instant now = Instant.now();
            volatileSessions.entrySet().removeIf(entry -> !entry.getValue().isValid(now));
            return CompletableFuture.completedFuture(null);
        }
        return sessionRepository.deleteExpired();
    }

    private boolean isValid(Session session, byte[] playerIpHash) {
        if (session == null || !session.isValid(Instant.now())) {
            return false;
        }
        if (!verifyIp) {
            return true;
        }
        byte[] storedIpHash = session.getTokenHash();
        return storedIpHash != null && playerIpHash != null
                && MessageDigest.isEqual(storedIpHash, playerIpHash);
    }

    public boolean isEnabled() { return enabled; }
    public boolean isPersistent() { return persistent; }
    public long getTimeoutSeconds() { return timeoutSeconds.get(); }
    public void setTimeoutSeconds(long seconds) { timeoutSeconds.set(validateTimeout(seconds)); }
    public boolean isVerifyIp() { return verifyIp; }
    public boolean isExtendWhileOnline() { return extendWhileOnline; }
    public void setExtendWhileOnline(boolean extendWhileOnline) { this.extendWhileOnline = extendWhileOnline; }

    private static long validateTimeout(long seconds) {
        if (seconds < 1 || seconds > 2_592_000L) {
            throw new IllegalArgumentException("Session timeout must be between 1 and 2592000 seconds");
        }
        return seconds;
    }
}
