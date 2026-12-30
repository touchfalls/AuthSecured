package io.github.touchfalls.authsecured.bootstrap;

import io.github.touchfalls.authsecured.application.SecurityService;
import io.github.touchfalls.authsecured.application.SessionService;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.SessionRepository;
import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class MaintenanceServiceTest {
    @Test
    void runsBothCleanupsOffCallerThreadAndStopsAfterClose() {
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        PlatformLogger logger = mock(PlatformLogger.class);
        AtomicReference<Thread> cleanupThread = new AtomicReference<>();
        when(sessions.cleanupExpiredSessions()).thenAnswer(invocation -> {
            cleanupThread.set(Thread.currentThread());
            return CompletableFuture.completedFuture(null);
        });
        when(security.purgeAuditLogs(30, 30)).thenReturn(CompletableFuture.completedFuture(null));

        MaintenanceService service = new MaintenanceService(sessions, security, logger, 60, 30);
        service.runIfDue(1_000L).join();
        assertNotSame(Thread.currentThread(), cleanupThread.get());
        service.runIfDue(2_000L).join();
        verify(sessions, times(1)).cleanupExpiredSessions();
        verify(security, times(1)).purgeAuditLogs(30, 30);
        service.close();
        service.runIfDue(100_000L).join();
        verify(sessions, times(1)).cleanupExpiredSessions();
    }

    @Test
    void extendsSessionsOfAuthenticatedPlayersAtMostOncePerInterval() {
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        UUID playerUuid = UUID.randomUUID();
        when(sessions.isEnabled()).thenReturn(true);
        when(sessions.isExtendWhileOnline()).thenReturn(true);
        when(sessions.getTimeoutSeconds()).thenReturn(1_800L);
        when(sessions.extendActiveSessions(any())).thenReturn(CompletableFuture.completedFuture(null));

        MaintenanceService service = new MaintenanceService(sessions, security, mock(PlatformLogger.class),
                60, 30, () -> Set.of(playerUuid));
        service.refreshSessionsIfDue(1_000L).join();
        service.refreshSessionsIfDue(30_000L).join();
        verify(sessions, times(1)).extendActiveSessions(Set.of(playerUuid));

        service.refreshSessionsIfDue(61_000L).join();
        verify(sessions, times(2)).extendActiveSessions(Set.of(playerUuid));
        service.close();
    }

    @Test
    void shortSessionTimeoutsAreRefreshedBeforeTheyLapse() {
        SessionService sessions = mock(SessionService.class);
        when(sessions.isEnabled()).thenReturn(true);
        when(sessions.isExtendWhileOnline()).thenReturn(true);
        when(sessions.getTimeoutSeconds()).thenReturn(20L);
        when(sessions.extendActiveSessions(any())).thenReturn(CompletableFuture.completedFuture(null));

        MaintenanceService service = new MaintenanceService(sessions, mock(SecurityService.class),
                mock(PlatformLogger.class), 60, 30, () -> Set.of(UUID.randomUUID()));
        service.refreshSessionsIfDue(1_000L).join();
        service.refreshSessionsIfDue(11_000L).join();
        verify(sessions, times(2)).extendActiveSessions(any());
        service.close();
    }

    @Test
    void shorteningTimeoutBringsTheNextRefreshForward() {
        SessionRepository repository = mock(SessionRepository.class);
        when(repository.extendActiveForDuration(any(), anyLong())).thenReturn(CompletableFuture.completedFuture(null));
        SessionService sessions = new SessionService(repository, true, true, 1_800, true);
        sessions.setExtendWhileOnline(true);
        UUID uuid = UUID.randomUUID();
        sessions.bind(io.github.touchfalls.authsecured.domain.session.Session.create(1L, uuid, "server", 1800));
        try (var service = new MaintenanceService(sessions, mock(SecurityService.class),
                mock(PlatformLogger.class), 60, 30, () -> Set.of(uuid))) {
            service.refreshSessionsIfDue(1_000L).join();
            sessions.setTimeoutSeconds(4);
            service.refreshSessionsIfDue(3_000L).join();
            verify(repository, times(2)).extendActiveForDuration(any(), anyLong());
        }
    }

    @Test
    void oneSecondSessionRefreshesAfterHalfASecond() {
        SessionService sessions = mock(SessionService.class);
        when(sessions.isEnabled()).thenReturn(true);
        when(sessions.isExtendWhileOnline()).thenReturn(true);
        when(sessions.getTimeoutSeconds()).thenReturn(1L);
        when(sessions.extendActiveSessions(any())).thenReturn(CompletableFuture.completedFuture(null));
        try (var service = new MaintenanceService(sessions, mock(SecurityService.class),
                mock(PlatformLogger.class), 60, 30, () -> Set.of(UUID.randomUUID()))) {
            service.refreshSessionsIfDue(1_000L).join();
            assertTrue(MaintenanceService.POLL_INTERVAL_TICKS * 50L <= 500, "poll at least every 500 ms at 20 TPS");
            service.refreshSessionsIfDue(1_499L).join();
            verify(sessions).extendActiveSessions(any());
            service.refreshSessionsIfDue(1_500L).join();
            verify(sessions, times(2)).extendActiveSessions(any());
        }
    }

    @Test
    void sessionsAreLeftAloneWhenExtensionIsDisabled() {
        SessionService sessions = mock(SessionService.class);
        when(sessions.isEnabled()).thenReturn(true);
        when(sessions.isExtendWhileOnline()).thenReturn(false);

        MaintenanceService service = new MaintenanceService(sessions, mock(SecurityService.class),
                mock(PlatformLogger.class), 60, 30, () -> Set.of(UUID.randomUUID()));
        service.refreshSessionsIfDue(1_000L).join();
        verify(sessions, never()).extendActiveSessions(any());
        service.close();
    }

    @Test
    void shorterCleanupIntervalAppliesToTheNextRun() {
        var sessions = mock(SessionService.class);
        var security = mock(SecurityService.class);
        when(sessions.cleanupExpiredSessions()).thenReturn(CompletableFuture.completedFuture(null));
        when(security.purgeAuditLogs(30, 30)).thenReturn(CompletableFuture.completedFuture(null));
        try (var service = new MaintenanceService(sessions, security, mock(PlatformLogger.class), 3600, 30)) {
            service.runIfDue(1000).join();
            service.configure(60, 30);
            service.runIfDue(61000).join();
            verify(sessions, times(2)).cleanupExpiredSessions();
        }
    }

    @Test
    void remoteChecksDoNotOverlapAndRetryAfterFailure() {
        var sessions = mock(SessionService.class);
        var security = mock(SecurityService.class);
        var pending = new CompletableFuture<Void>();
        when(sessions.checkOnlineCredentials(any())).thenReturn(pending);
        when(sessions.cleanupExpiredSessions()).thenReturn(CompletableFuture.completedFuture(null));
        when(security.purgeAuditLogs(30, 30)).thenReturn(CompletableFuture.completedFuture(null));
        try (var service = new MaintenanceService(sessions, security, mock(PlatformLogger.class),
                3600, 30, Set::of, ignored -> fail())) {
            service.runIfDue(1000).join();
            service.runIfDue(3000).join();
            verify(sessions).checkOnlineCredentials(any());
            pending.completeExceptionally(new IllegalStateException("offline"));
            service.runIfDue(3100).join();
            service.runIfDue(3200).join();
            verify(sessions, times(2)).checkOnlineCredentials(any());
        }
    }

    @Test
    void retriesPendingRevocationsEveryTwoSecondsAndAuditsSuccess() {
        var sessions = mock(SessionService.class);
        var security = mock(SecurityService.class);
        when(sessions.cleanupExpiredSessions()).thenReturn(CompletableFuture.completedFuture(null));
        when(security.purgeAuditLogs(30, 30)).thenReturn(CompletableFuture.completedFuture(null));
        when(security.logSecurityEvent(any(), any(), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        doAnswer(invocation -> {
            Consumer<Long> callback = invocation.getArgument(0);
            callback.accept(42L);
            return null;
        }).when(sessions).retryPendingRevocations(any());

        try (var service = new MaintenanceService(sessions, security, mock(PlatformLogger.class), 3600, 30)) {
            service.runIfDue(1_000L).join();
            service.runIfDue(2_999L).join();
            verify(sessions, times(1)).retryPendingRevocations(any());
            verify(security, times(1)).logSecurityEvent(42L, SecurityEventType.SESSION_REVOKED, null, "{}");

            service.runIfDue(3_000L).join();
            verify(sessions, times(2)).retryPendingRevocations(any());
            verify(security, times(2)).logSecurityEvent(42L, SecurityEventType.SESSION_REVOKED, null, "{}");

            service.close();
            service.runIfDue(10_000L).join();
            verify(sessions, times(2)).retryPendingRevocations(any());
        }
    }
}
