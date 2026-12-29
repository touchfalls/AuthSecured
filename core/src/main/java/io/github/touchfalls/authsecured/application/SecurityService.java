package io.github.touchfalls.authsecured.application;

import io.github.touchfalls.authsecured.domain.auth.LoginAttempt;
import io.github.touchfalls.authsecured.domain.security.SecurityEvent;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.domain.security.AuditEntry;
import io.github.touchfalls.authsecured.ports.AuditRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicLong;

public class SecurityService {

    private final AuditRepository auditRepository;
    private final boolean auditEnabled;

    private final PlatformLogger logger;
    private final AtomicLong failedWrites = new AtomicLong();

    public SecurityService(AuditRepository auditRepository, boolean auditEnabled, PlatformLogger logger) {
        this.logger = logger;
        this.auditRepository = auditRepository;
        this.auditEnabled = auditEnabled;
    }

    public CompletableFuture<Void> logLoginAttempt(Long accountId, byte[] ipHash, boolean success, String reason) {
        if (!auditEnabled) return CompletableFuture.completedFuture(null);
        LoginAttempt attempt = new LoginAttempt(null, accountId, ipHash, success, reason, Instant.now());
        return observeWrite(auditRepository.recordLoginAttempt(attempt));
    }

    public CompletableFuture<Void> logSecurityEvent(Long accountId, SecurityEventType eventType, byte[] ipHash, String metadataJson) {
        if (!auditEnabled) return CompletableFuture.completedFuture(null);
        SecurityEvent event = new SecurityEvent(null, accountId, eventType, ipHash,
                normalizeMetadata(metadataJson), Instant.now());
        return observeWrite(auditRepository.recordSecurityEvent(event));
    }

    public long failedWrites() {
        return failedWrites.get();
    }

    // A lost audit row must be visible without undoing an already committed operation.
    private CompletableFuture<Void> observeWrite(CompletableFuture<Void> write) {
        return write.exceptionally(error -> {
            long count = failedWrites.incrementAndGet();
            if (count == 1 || count % 100 == 0) {
                logger.warning("AuthSecured audit writes failed since startup: " + count + ". Database details are hidden.");
            }
            return null;
        });
    }

    /**
     * Metadata is stored as JSON (JSONB on PostgreSQL). Plain text from older callers
     * is wrapped into a JSON object instead of failing the insert.
     */
    static String normalizeMetadata(String metadata) {
        if (metadata == null || metadata.isBlank()) return "{}";
        String trimmed = metadata.strip();
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) return trimmed;
        return "{\"detail\":" + quoteJson(trimmed) + "}";
    }

    public static String quoteJson(String value) {
        StringBuilder escaped = new StringBuilder(value.length() + 2).append('"');
        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> escaped.append("\\\"");
                case '\\' -> escaped.append("\\\\");
                default -> {
                    if (c < 0x20) escaped.append(String.format("\\u%04x", (int) c));
                    else escaped.append(c);
                }
            }
        }
        return escaped.append('"').toString();
    }

    public CompletableFuture<Void> purgeAuditLogs(int loginAttemptsDays, int securityEventsDays) {
        return auditRepository.purgeOldRecords(loginAttemptsDays, securityEventsDays);
    }

    public CompletableFuture<List<AuditEntry>> findRecentAuditEntries(int limit, String usernameNormalized) {
        if (!auditEnabled) {
            return CompletableFuture.completedFuture(List.of());
        }
        int safeLimit = Math.max(1, Math.min(limit, 100));
        return auditRepository.findRecent(safeLimit, usernameNormalized);
    }

    public boolean isAuditEnabled() {
        return auditEnabled;
    }
}
