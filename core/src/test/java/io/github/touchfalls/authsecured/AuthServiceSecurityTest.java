package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.application.*;
import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.account.AccountStatus;
import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.SecurityNotifier;
import io.github.touchfalls.authsecured.ports.SessionRepository;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AuthServiceSecurityTest {

    private static final byte[] IP = {1};

    @Test
    void passwordChangeFailureLogsOnlyCauseType() {
        PasswordService passwords = mock(PasswordService.class);
        LoginService login = mock(LoginService.class);
        PlatformLogger logger = mock(PlatformLogger.class);
        when(passwords.validatePolicy(any())).thenReturn(true);
        when(login.verifyCredentials(any(), any(), any(), any())).thenReturn(CompletableFuture.failedFuture(
                new IllegalStateException("password=secret")));
        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, mock(SessionService.class), mock(SecurityService.class),
                mock(AccountRepository.class), logger);
        assertEquals(AuthResult.INTERNAL_ERROR, service.changePassword(UUID.randomUUID(), "Player",
                "oldPassword12".toCharArray(), "newPassword12".toCharArray(), IP).join());
        org.mockito.ArgumentCaptor<String> message = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(logger).severe(message.capture());
        org.junit.jupiter.api.Assertions.assertFalse(message.getValue().contains("password=secret"));
    }

    @Test
    void rejectsChangingPasswordToTheCurrentPassword() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        LoginService login = mock(LoginService.class);
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        when(passwords.validatePolicy(any())).thenReturn(true);
        when(login.verifyCredentials(eq(uuid), any(), any(), any())).thenReturn(CompletableFuture.completedFuture(
                new LoginService.CredentialCheck(AuthResult.SUCCESS, account, "player")));
        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, mock(SessionService.class), mock(SecurityService.class), accounts);
        char[] same = "samePassword12".toCharArray();

        assertEquals(AuthResult.PASSWORD_UNCHANGED,
                service.changePassword(uuid, "Player", same, same.clone(), IP).join());
        verify(passwords, never()).hashPasswordAsync(any());
        verify(accounts, never()).updatePasswordHash(any(), any(), any(), any(), any());
    }

    @Test
    void rejectedCredentialCheckNeverChangesThePassword() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        LoginService login = mock(LoginService.class);
        when(passwords.validatePolicy(any())).thenReturn(true);
        when(login.verifyCredentials(any(), any(), any(), any())).thenReturn(CompletableFuture.completedFuture(
                new LoginService.CredentialCheck(AuthResult.RATE_LIMITED, null, "player")));
        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, mock(SessionService.class), mock(SecurityService.class), accounts);

        assertEquals(AuthResult.RATE_LIMITED, service.changePassword(UUID.randomUUID(), "Player",
                "guess123456".toCharArray(), "newPassword12".toCharArray(), IP).join());
        verify(passwords, never()).hashPasswordAsync(any());
        verify(accounts, never()).updatePasswordHash(any(), any(), any(), any(), any());
    }

    /** End-to-end with a real LoginService: a wrong old password counts as a failed login. */
    @Test
    void wrongOldPasswordIsCountedLikeAFailedLogin() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        RateLimitService limits = permissiveLimits();
        SecurityService security = auditSink();
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        when(passwords.validatePolicy(any())).thenReturn(true);
        when(passwords.verifyPasswordAsync(any(), eq("hash"))).thenReturn(CompletableFuture.completedFuture(false));
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(accounts.incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any()))
                .thenReturn(CompletableFuture.completedFuture(1));
        LoginService login = new LoginService(accounts, passwords, limits, mock(SessionService.class),
                security, 5, 900);
        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, mock(SessionService.class), security, accounts);

        assertEquals(AuthResult.INVALID_PASSWORD, service.changePassword(uuid, "Player",
                "guess123456".toCharArray(), "newPassword12".toCharArray(), IP).join());
        verify(accounts).incrementFailedAttemptsAtomic(any(), eq(5), eq(900L), eq(600L), any());
        verify(limits).recordFailedLoginAttempt("player", IP);
        verify(accounts, never()).updatePasswordHash(any(), any(), any(), any(), any());
    }

    @Test
    void rateLimitedPlayerCannotGuessThroughPasswordChange() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        RateLimitService limits = permissiveLimits();
        when(limits.isAccountRateLimited("player")).thenReturn(CompletableFuture.completedFuture(true));
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        when(passwords.validatePolicy(any())).thenReturn(true);
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        SecurityService security = auditSink();
        LoginService login = new LoginService(accounts, passwords, limits, mock(SessionService.class),
                security, 5, 900);
        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, mock(SessionService.class), security, accounts);

        assertEquals(AuthResult.RATE_LIMITED, service.changePassword(uuid, "Player",
                "guess123456".toCharArray(), "newPassword12".toCharArray(), IP).join());
        verify(passwords, never()).verifyPasswordAsync(any(), any());
    }

    @Test
    void lockedAccountCannotChangePasswordEvenWithTheRightPassword() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        account.lockUntil(Instant.now().plusSeconds(600));
        when(passwords.validatePolicy(any())).thenReturn(true);
        when(passwords.verifyPasswordAsync(any(), eq("hash"))).thenReturn(CompletableFuture.completedFuture(true));
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        SecurityService security = auditSink();
        LoginService login = new LoginService(accounts, passwords, permissiveLimits(), mock(SessionService.class),
                security, 5, 900);
        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, mock(SessionService.class), security, accounts);

        assertEquals(AuthResult.ACCOUNT_LOCKED, service.changePassword(uuid, "Player",
                "rightPassword1".toCharArray(), "newPassword12".toCharArray(), IP).join());
        verify(accounts, never()).updatePasswordHash(any(), any(), any(), any(), any());
    }

    @Test
    void expiredTemporaryPasswordCannotBeChanged() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "temporary-hash");
        account.setTemporaryPassword("temporary-hash", Instant.now().minusSeconds(1));
        when(passwords.validatePolicy(any())).thenReturn(true);
        when(passwords.verifyPasswordAsync(any(), eq("temporary-hash")))
                .thenReturn(CompletableFuture.completedFuture(true));
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        SecurityService security = auditSink();
        LoginService login = new LoginService(accounts, passwords, permissiveLimits(), mock(SessionService.class),
                security, 5, 900);
        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, mock(SessionService.class), security, accounts);

        assertEquals(AuthResult.TEMPORARY_PASSWORD_EXPIRED, service.changePassword(uuid, "Player",
                "Temporary123".toCharArray(), "newPassword12".toCharArray(), IP).join());
        verify(accounts, never()).updatePasswordHash(any(), any(), any(), any(), any());
    }

    private static RateLimitService permissiveLimits() {
        RateLimitService limits = mock(RateLimitService.class);
        when(limits.getAccountWindowSeconds()).thenReturn(600L);
        when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.recordFailedLoginAttempt(anyString(), any())).thenReturn(CompletableFuture.completedFuture(null));
        when(limits.recordSuccessfulLogin(anyString())).thenReturn(CompletableFuture.completedFuture(null));
        return limits;
    }

    private static SecurityService auditSink() {
        SecurityService security = mock(SecurityService.class);
        when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        when(security.logSecurityEvent(any(), any(SecurityEventType.class), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        return security;
    }

    @Test
    void onlyActualSessionRevocationsAreAudited() {
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        UUID uuid = UUID.randomUUID();
        when(sessions.revokeActiveSessionForPlayer(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(9L)))
                .thenReturn(CompletableFuture.completedFuture(Optional.<Long>empty()));
        when(security.logSecurityEvent(any(), any(), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        AuthService service = new AuthService(mock(RegistrationService.class), mock(LoginService.class),
                mock(PasswordService.class), sessions, security, mock(AccountRepository.class));

        service.revokeSavedSessions(uuid).join();
        service.revokeSavedSessions(uuid).join();
        verify(security).logSecurityEvent(9L, SecurityEventType.SESSION_REVOKED, null, "{}");
    }

    @Test
    void sessionRevocationSucceedsWhenAuditEventFails() {
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        PlatformLogger logger = mock(PlatformLogger.class);
        UUID uuid = UUID.randomUUID();
        when(sessions.revokeActiveSessionForPlayer(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(9L)));
        when(security.logSecurityEvent(9L, SecurityEventType.SESSION_REVOKED, null, "{}"))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("audit=secret")));
        AuthService service = new AuthService(mock(RegistrationService.class), mock(LoginService.class),
                mock(PasswordService.class), sessions, security, mock(AccountRepository.class), logger);

        service.revokeSavedSessions(uuid).join();

        org.mockito.ArgumentCaptor<String> warning = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(logger).warning(warning.capture());
        assertFalse(warning.getValue().contains("audit=secret"));
    }

    @Test
    void discardingStaleVolatileSessionPreservesNewerSessionForSameAccount() {
        AccountRepository accounts = mock(AccountRepository.class);
        SessionService sessions = new SessionService(mock(SessionRepository.class), true, false, 600, true);
        SecurityService security = auditSink();
        LoginService login = new LoginService(accounts, mock(PasswordService.class),
                permissiveLimits(), sessions, security, 5, 900);
        AuthService service = new AuthService(mock(RegistrationService.class), login,
                mock(PasswordService.class), sessions, security, accounts);

        UUID uuid = UUID.randomUUID();
        Instant t1 = Instant.parse("2026-01-01T12:00:00Z");
        Instant t2 = t1.plusSeconds(60);
        Account updatedAccount = new Account(1L, uuid, "Player", "player", "new-hash",
                AccountStatus.ACTIVE, 0, null, t1, t2, null, t2);
        CompletableFuture<Optional<Account>> pendingFind = new CompletableFuture<>();
        when(accounts.findByUuid(uuid))
                .thenReturn(pendingFind)
                .thenReturn(CompletableFuture.completedFuture(Optional.of(updatedAccount)));
        when(accounts.exchangeLastLoginIpHash(1L, IP))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(IP)));

        Session staleSession = sessions.createSession(1L, uuid, IP, "server", t1).join();
        CompletableFuture<LoginService.LoginOutcome> staleRestore = service.restoreWithDetails(uuid, "Player", IP);
        assertFalse(staleRestore.isDone());

        Session freshSession = sessions.createSession(1L, uuid, IP, "server", t2).join();
        assertNotEquals(staleSession.getId(), freshSession.getId());

        pendingFind.complete(Optional.of(updatedAccount));

        assertEquals(AuthResult.NO_SESSION, staleRestore.join().result());
        assertTrue(sessions.isValidActiveSession(uuid, IP).join());
        LoginService.LoginOutcome freshRestore = service.restoreWithDetails(uuid, "Player", IP).join();
        assertEquals(AuthResult.SUCCESS, freshRestore.result());
        assertNotNull(freshRestore.session());
        assertEquals(freshSession.getId(), freshRestore.session().getId());
    }

    @Test
    void rejectedRestoreDoesNotUpdateLastLoginAddressOrAlert() {
        var accounts = mock(AccountRepository.class);
        var repository = mock(SessionRepository.class);
        var notifier = mock(SecurityNotifier.class);
        var sessions = new SessionService(repository, true, true, 600, true);
        var security = auditSink();
        var login = new LoginService(accounts, mock(PasswordService.class), permissiveLimits(), sessions, security, 5, 900, notifier);
        var auth = new AuthService(mock(RegistrationService.class), login, mock(PasswordService.class),
                sessions, security, accounts);
        var uuid = UUID.randomUUID();
        var old = Session.create(1L, uuid, IP, "first", 600).withCredentials(Instant.now(), 0);
        when(repository.findRestorableByPlayerUuid(uuid, IP)).thenReturn(CompletableFuture.completedFuture(Optional.of(old)));
        var pendingObserved = new CompletableFuture<Set<UUID>>();
        when(repository.findSavedSessionIdsByAccount(1L)).thenReturn(pendingObserved);
        when(repository.isRestorable(argThat(session -> session.getId().equals(old.getId()))))
                .thenReturn(CompletableFuture.completedFuture(false));

        var restore = auth.restoreWithDetails(uuid, "Steve", IP);
        assertFalse(restore.isDone());
        verify(repository, never()).isRestorable(any());
        verify(accounts, never()).exchangeLastLoginIpHash(any(), any());

        pendingObserved.complete(Set.of(old.getId()));

        assertEquals(AuthResult.NO_SESSION, restore.join().result());
        verify(repository).isRestorable(any());
        verify(accounts, never()).exchangeLastLoginIpHash(any(), any());
        verify(notifier, never()).newAddress(anyString());
        verify(security, never()).logSecurityEvent(any(), eq(SecurityEventType.LOGIN_NEW_ADDRESS), any(), anyString());
    }

    @Test
    void confirmedRestoreUpdatesAddressAndAlertsOnlyWhenAddressChanged() {
        var accounts = mock(AccountRepository.class);
        var repository = mock(SessionRepository.class);
        var notifier = mock(SecurityNotifier.class);
        var sessions = new SessionService(repository, true, true, 600, true);
        var security = auditSink();
        var login = new LoginService(accounts, mock(PasswordService.class), permissiveLimits(), sessions, security, 5, 900, notifier);
        var auth = new AuthService(mock(RegistrationService.class), login, mock(PasswordService.class),
                sessions, security, accounts);
        var uuid = UUID.randomUUID();
        var saved = Session.create(1L, uuid, IP, "first", 600).withCredentials(Instant.now(), 0);
        when(repository.findRestorableByPlayerUuid(uuid, IP)).thenReturn(CompletableFuture.completedFuture(Optional.of(saved)));
        when(repository.findSavedSessionIdsByAccount(1L)).thenReturn(CompletableFuture.completedFuture(Set.of(saved.getId())));
        when(repository.isRestorable(argThat(session -> session.getId().equals(saved.getId()))))
                .thenReturn(CompletableFuture.completedFuture(true));

        // Different previous address: alerts and logs LOGIN_NEW_ADDRESS.
        when(accounts.exchangeLastLoginIpHash(1L, IP))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(new byte[]{2})));
        var changedOutcome = auth.restoreWithDetails(uuid, "Steve", IP).join();
        assertEquals(AuthResult.SUCCESS_NEW_ADDRESS, changedOutcome.result());
        verify(accounts).exchangeLastLoginIpHash(1L, IP);
        verify(notifier).newAddress("Steve");
        verify(security).logSecurityEvent(1L, SecurityEventType.LOGIN_NEW_ADDRESS, IP, "{}");

        // Same previous address: updates address, does not alert or log LOGIN_NEW_ADDRESS.
        clearInvocations(accounts, notifier, security);
        when(accounts.exchangeLastLoginIpHash(1L, IP))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(IP)));
        var sameOutcome = auth.restoreWithDetails(uuid, "Steve", IP).join();
        assertEquals(AuthResult.SUCCESS, sameOutcome.result());
        verify(accounts).exchangeLastLoginIpHash(1L, IP);
        verify(notifier, never()).newAddress(anyString());
        verify(security, never()).logSecurityEvent(any(), eq(SecurityEventType.LOGIN_NEW_ADDRESS), any(), anyString());
    }

    @Test
    void localTemporaryPasswordStateInvalidatesOnSupersedingResetPasswordChangeAndUnregister() {
        var accounts = mock(AccountRepository.class);
        var passwords = mock(PasswordService.class);
        var sessions = mock(SessionService.class);
        var security = auditSink();
        var login = new LoginService(accounts, passwords, permissiveLimits(), sessions, security, 5, 900);
        var auth = new AuthService(mock(RegistrationService.class), login, passwords, sessions, security, accounts);

        UUID uuid = UUID.randomUUID();
        UUID adminId = UUID.randomUUID();
        Instant initialTime = Instant.parse("2026-01-01T12:00:00Z");
        AtomicReference<Account> stored = new AtomicReference<>(new Account(
                1L, uuid, "Steve", "steve", "hash-0", AccountStatus.ACTIVE,
                0, null, initialTime, initialTime, null, initialTime));

        when(accounts.findByUsernameNormalized("steve")).thenAnswer(call ->
                CompletableFuture.completedFuture(Optional.ofNullable(stored.get())));
        when(accounts.findByUuid(uuid)).thenAnswer(call ->
                CompletableFuture.completedFuture(Optional.ofNullable(stored.get())));
        when(accounts.exchangeLastLoginIpHash(eq(1L), any())).thenReturn(CompletableFuture.completedFuture(Optional.of(IP)));
        when(passwords.validatePolicy(any())).thenReturn(true);
        when(passwords.verifyPasswordAsync(any(), anyString())).thenReturn(CompletableFuture.completedFuture(true));
        when(passwords.hashPasswordAsync(any())).thenAnswer(call ->
                CompletableFuture.completedFuture("hash-" + UUID.randomUUID()));
        when(accounts.updatePasswordHash(eq(1L), anyString(), anyString(), any(Instant.class), any()))
                .thenAnswer(call -> {
                    Account current = stored.get();
                    String expectedHash = call.getArgument(1);
                    String newHash = call.getArgument(2);
                    Instant changedAt = call.getArgument(3);
                    Instant expiry = call.getArgument(4);
                    if (current == null || !current.getPasswordHash().equals(expectedHash)) {
                        return CompletableFuture.completedFuture(new AccountRepository.PasswordUpdate(false, false));
                    }
                    stored.set(new Account(1L, uuid, "Steve", "steve", newHash, AccountStatus.ACTIVE,
                            0, null, initialTime, changedAt, null, changedAt, expiry != null, expiry));
                    return CompletableFuture.completedFuture(new AccountRepository.PasswordUpdate(true, false));
                });
        when(accounts.delete(1L)).thenAnswer(call -> {
            stored.set(null);
            return CompletableFuture.completedFuture(true);
        });
        when(sessions.createSession(eq(1L), eq(uuid), eq(IP), anyString(), any(Instant.class)))
                .thenReturn(CompletableFuture.completedFuture(Session.create(1L, uuid, IP, "server", 600)));

        assertFalse(auth.isTemporaryPasswordLocallyCurrent(null));
        var expired = new TemporaryPasswordReset(uuid, 1L, initialTime, "Expired12345".toCharArray(), initialTime);
        assertFalse(auth.isTemporaryPasswordLocallyCurrent(expired));

        // Reset #1 -> Reset #2 supersedes Reset #1 locally.
        TemporaryPasswordReset reset1 = auth.issueTemporaryPassword("Steve", 18, 900, adminId).join();
        assertTrue(auth.isTemporaryPasswordLocallyCurrent(reset1));

        TemporaryPasswordReset reset2 = auth.issueTemporaryPassword("Steve", 18, 900, adminId).join();
        assertFalse(auth.isTemporaryPasswordLocallyCurrent(reset1));
        assertTrue(auth.isTemporaryPasswordLocallyCurrent(reset2));

        // Player /changepassword invalidates Reset #2 locally.
        assertEquals(AuthResult.SUCCESS, auth.changePassword(uuid, "Steve",
                reset2.copyPassword(), "BrandNewPassword1!".toCharArray(), IP).join());
        assertFalse(auth.isTemporaryPasswordLocallyCurrent(reset2));

        // Reset #3 followed by unregister invalidates Reset #3 locally.
        TemporaryPasswordReset reset3 = auth.issueTemporaryPassword("Steve", 18, 900, adminId).join();
        assertTrue(auth.isTemporaryPasswordLocallyCurrent(reset3));

        assertEquals(Optional.of(uuid), auth.unregisterAccount("Steve", adminId).join());
        assertFalse(auth.isTemporaryPasswordLocallyCurrent(reset3));
    }
}
