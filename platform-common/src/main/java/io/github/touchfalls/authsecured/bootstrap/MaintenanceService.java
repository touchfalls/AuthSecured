package io.github.touchfalls.authsecured.bootstrap;

import io.github.touchfalls.authsecured.application.SecurityService;
import io.github.touchfalls.authsecured.application.SessionService;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.ports.PlatformLogger;

import java.util.Collection;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.function.Consumer;

/** Starts database maintenance from platform ticks without doing cleanup on the server thread. */
public final class MaintenanceService implements AutoCloseable {
    // At 20 TPS, poll twice per half-second refresh of a one-second session.
    public static final int POLL_INTERVAL_TICKS = 5;
    private static final long MAX_SESSION_REFRESH_INTERVAL_MILLIS = 60_000;

    private final SessionService sessions;
    private final SecurityService security;
    private final PlatformLogger logger;
    private final Supplier<? extends Collection<UUID>> authenticatedPlayers;
    private final ExecutorService executor = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "authsecured-maintenance");
        thread.setDaemon(true);
        return thread;
    });
    private final Consumer<Session> staleConnection;
    private final AtomicBoolean checkingCredentials = new AtomicBoolean();
    private volatile long nextSessionCheck;
    private volatile long nextCredentialCheck;
    private volatile long lastRunMillis = -1;
    private final AtomicBoolean running = new AtomicBoolean();
    private final AtomicLong nextSessionRefreshMillis = new AtomicLong();
    private volatile long scheduledTimeoutSeconds;
    private final AtomicBoolean refreshingSessions = new AtomicBoolean();
    private final AtomicBoolean closed = new AtomicBoolean();
    private volatile int intervalSeconds;
    private volatile int retentionDays;

    public MaintenanceService(SessionService sessions, SecurityService security,
                              PlatformLogger logger, int intervalSeconds, int retentionDays) {
        this(sessions, security, logger, intervalSeconds, retentionDays, Set::of);
    }

    /**
     * @param authenticatedPlayers online players whose sessions are kept alive while
     *                             {@code session.extend-while-online} is enabled
     */
    public MaintenanceService(SessionService sessions, SecurityService security,
                              PlatformLogger logger, int intervalSeconds, int retentionDays,
                              Supplier<? extends Collection<UUID>> authenticatedPlayers) {
        this(sessions, security, logger, intervalSeconds, retentionDays, authenticatedPlayers, null);
    }

    MaintenanceService(SessionService sessions, SecurityService security, PlatformLogger logger,
                       int intervalSeconds, int retentionDays, Supplier<? extends Collection<UUID>> authenticatedPlayers,
                       Consumer<Session> staleConnection) {
        this.staleConnection = staleConnection;
        this.sessions = sessions;
        this.security = security;
        this.logger = logger;
        this.authenticatedPlayers = authenticatedPlayers;
        configure(intervalSeconds, retentionDays);
    }

    public void configure(int intervalSeconds, int retentionDays) {
        if (intervalSeconds < 60 || intervalSeconds > 86_400 || retentionDays < 1 || retentionDays > 3_650) {
            throw new IllegalArgumentException("Invalid maintenance interval or audit retention");
        }
        this.intervalSeconds = intervalSeconds;
        this.retentionDays = retentionDays;
    }

    public CompletableFuture<Void> runIfDue(long nowMillis) {
        if (!closed.get() && nowMillis >= nextSessionCheck) {
            nextSessionCheck = nowMillis + 2_000;
            sessions.retryPendingRevocations(id -> security.logSecurityEvent(id, SecurityEventType.SESSION_REVOKED, null, "{}"));
        }
        if (staleConnection != null && !closed.get() && nowMillis >= nextCredentialCheck
                && checkingCredentials.compareAndSet(false, true)) {
            nextCredentialCheck = nowMillis + 2_000;
            sessions.checkOnlineCredentials(staleConnection).whenComplete((ignored, error) -> {
                checkingCredentials.set(false);
                if (error != null) logger.warning("Could not check online accounts for remote changes.");
            });
        }
        refreshSessionsIfDue(nowMillis);
        if (closed.get() || (lastRunMillis >= 0 && nowMillis - lastRunMillis < intervalSeconds * 1_000L)
                || !running.compareAndSet(false, true)) {
            return CompletableFuture.completedFuture(null);
        }
        lastRunMillis = nowMillis;
        int days = retentionDays;
        return CompletableFuture.runAsync(() -> {
            sessions.cleanupExpiredSessions().join();
            security.purgeAuditLogs(days, days).join();
        }, executor).whenComplete((ignored, error) -> {
            running.set(false);
            if (error != null) {
                logger.severe("AuthSecured maintenance failed. Database details are hidden.");
            }
        });
    }

    /**
     * Pushes back the expiry of online players' sessions often enough that none lapses
     * while its player is still connected, even with a session timeout below a minute.
     */
    CompletableFuture<Void> refreshSessionsIfDue(long nowMillis) {
        if (closed.get() || !sessions.isEnabled() || !sessions.isExtendWhileOnline()) {
            return CompletableFuture.completedFuture(null);
        }
        long timeoutSeconds = sessions.getTimeoutSeconds();
        if (timeoutSeconds == scheduledTimeoutSeconds && nowMillis < nextSessionRefreshMillis.get()) {
            return CompletableFuture.completedFuture(null);
        }
        if (!refreshingSessions.compareAndSet(false, true)) return CompletableFuture.completedFuture(null);
        scheduledTimeoutSeconds = timeoutSeconds;
        long refreshMillis = Math.min(MAX_SESSION_REFRESH_INTERVAL_MILLIS, timeoutSeconds * 500L);
        nextSessionRefreshMillis.set(nowMillis + refreshMillis);
        CompletableFuture<Void> refresh;
        try {
            refresh = sessions.extendActiveSessions(Set.copyOf(authenticatedPlayers.get()));
        } catch (RuntimeException exception) {
            refresh = CompletableFuture.failedFuture(exception);
        }
        return refresh.whenComplete((ignored, error) -> {
            refreshingSessions.set(false);
            if (error != null) {
                logger.severe("AuthSecured could not extend online players' sessions. Database details are hidden.");
            }
        });
    }

    @Override
    public void close() {
        closed.set(true);
        executor.shutdownNow();
    }
}
