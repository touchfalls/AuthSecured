package io.github.touchfalls.authsecured.domain.session;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Objects;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

public class Session {
    private final UUID id;
    private final Long accountId;
    private final UUID playerUuid;
    private final byte[] tokenHash;
    private final String serverId;
    private final Instant createdAt;
    private final Instant expiresAt;
    private final Instant revokedAt;
    private final Instant passwordChangedAt;
    private final int failedAttempts;
    private final Set<UUID> observedSavedSessions;

    public Session(UUID id, Long accountId, UUID playerUuid, byte[] tokenHash, String serverId,
                   Instant createdAt, Instant expiresAt, Instant revokedAt) {
        this(id, accountId, playerUuid, tokenHash, serverId, createdAt, expiresAt, revokedAt, null, 0);
    }

    public Session(UUID id, Long accountId, UUID playerUuid, byte[] tokenHash, String serverId,
                   Instant createdAt, Instant expiresAt, Instant revokedAt, Instant passwordChangedAt, int failedAttempts) {
        this(id, accountId, playerUuid, tokenHash, serverId, createdAt, expiresAt, revokedAt, passwordChangedAt,
                failedAttempts, Set.of(id));
    }

    private Session(UUID id, Long accountId, UUID playerUuid, byte[] tokenHash, String serverId,
                    Instant createdAt, Instant expiresAt, Instant revokedAt, Instant passwordChangedAt,
                    int failedAttempts, Set<UUID> observedSavedSessions) {
        this.observedSavedSessions = observedSavedSessions;
        this.passwordChangedAt = passwordChangedAt;
        this.failedAttempts = failedAttempts;
        this.id = Objects.requireNonNull(id, "Session ID cannot be null");
        this.accountId = accountId;
        this.playerUuid = Objects.requireNonNull(playerUuid, "Player UUID cannot be null");
        this.tokenHash = tokenHash != null ? Arrays.copyOf(tokenHash, tokenHash.length) : null;
        this.serverId = serverId;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
        this.expiresAt = Objects.requireNonNull(expiresAt, "ExpiresAt cannot be null");
        this.revokedAt = revokedAt;
    }

    public static Session create(Long accountId, UUID playerUuid, String serverId, long durationSeconds) {
        return create(accountId, playerUuid, null, serverId, durationSeconds);
    }

    public static Session create(Long accountId, UUID playerUuid, byte[] ipHash,
                                 String serverId, long durationSeconds) {
        return create(accountId, playerUuid, ipHash, serverId, Instant.now(), durationSeconds);
    }

    public static Session create(Long accountId, UUID playerUuid, byte[] ipHash,
                                 String serverId, Instant createdAt, long durationSeconds) {
        Instant created = (createdAt != null ? createdAt : Instant.now()).truncatedTo(ChronoUnit.MICROS);
        return new Session(
                UUID.randomUUID(),
                accountId,
                playerUuid,
                ipHash,
                serverId,
                created,
                created.plusSeconds(durationSeconds),
                null
        );
    }

    public boolean isValid(Instant currentTime) {
        if (revokedAt != null) return false;
        return currentTime.isBefore(expiresAt);
    }

    /** Copy of this session with a different expiry. */
    public Session withExpiresAt(Instant newExpiresAt) {
        return new Session(id, accountId, playerUuid, tokenHash, serverId, createdAt, newExpiresAt, revokedAt, passwordChangedAt, failedAttempts, observedSavedSessions);
    }

    public Session withCredentials(Instant changedAt, int failures) {
        return new Session(id, accountId, playerUuid, tokenHash, serverId, createdAt, expiresAt, revokedAt, changedAt, failures, observedSavedSessions);
    }

    public Session revokedByPasswordChange(Instant now) {
        return new Session(id, accountId, playerUuid, tokenHash, serverId, createdAt, expiresAt, now, now, 0, observedSavedSessions);
    }

    public Session withRevokedAt(Instant revokedAt) {
        return new Session(id, accountId, playerUuid, tokenHash, serverId, createdAt, expiresAt, revokedAt, passwordChangedAt, failedAttempts, observedSavedSessions);
    }

    public Session withObservedSavedSessions(Set<UUID> ids) {
        var observed = new HashSet<>(ids);
        observed.add(id);
        return new Session(id, accountId, playerUuid, tokenHash, serverId, createdAt, expiresAt, revokedAt,
                passwordChangedAt, failedAttempts, Set.copyOf(observed));
    }

    public Set<UUID> getObservedSavedSessions() { return observedSavedSessions; }
    public Instant getPasswordChangedAt() { return passwordChangedAt; }
    public int getFailedAttempts() { return failedAttempts; }
    public UUID getId() { return id; }
    public Long getAccountId() { return accountId; }
    public UUID getPlayerUuid() { return playerUuid; }
    public byte[] getTokenHash() {
        return tokenHash != null ? Arrays.copyOf(tokenHash, tokenHash.length) : null;
    }
    public String getServerId() { return serverId; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getRevokedAt() { return revokedAt; }
}
