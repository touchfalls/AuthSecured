package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.application.*;
import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.SecurityNotifier;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class LoginServiceSecurityTest {

    @Test
    void unknownIpIsRejectedBeforeRateLimitAuditOrSessionCreation() {
        RateLimitService limits = mock(RateLimitService.class);
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        PlatformLogger logger = mock(PlatformLogger.class);
        LoginService service = new LoginService(mock(AccountRepository.class), mock(PasswordService.class),
                limits, sessions, security, 5, 900, SecurityNotifier.NOOP, logger);

        assertEquals(AuthResult.INTERNAL_ERROR,
                service.login(UUID.randomUUID(), "Player", "secret".toCharArray(), null).join());
        verifyNoInteractions(limits, sessions, security);
        verify(logger).severe(contains("client IP is unavailable"));
    }

    @Test
    void logsInternalFailureWithoutExceptionMessage() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        RateLimitService limits = mock(RateLimitService.class);
        PlatformLogger logger = mock(PlatformLogger.class);
        when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.failedFuture(
                new IllegalStateException("password=secret ip=192.0.2.1")));
        LoginService service = new LoginService(accounts, passwords, limits,
                mock(SessionService.class), mock(SecurityService.class), 5, 900,
                SecurityNotifier.NOOP, logger);
        assertEquals(AuthResult.INTERNAL_ERROR,
                service.login(UUID.randomUUID(), "Player", "secret".toCharArray(), new byte[]{1}).join());
        org.mockito.ArgumentCaptor<String> message = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(logger).severe(message.capture());
        org.junit.jupiter.api.Assertions.assertFalse(message.getValue().contains("password=secret"));
        org.junit.jupiter.api.Assertions.assertFalse(message.getValue().contains("192.0.2.1"));
        org.junit.jupiter.api.Assertions.assertTrue(message.getValue().contains("IllegalStateException"));
    }

    @Test
    void lockedAccountAnswersIdenticallyForWrongAndCorrectPasswords() {
        for (boolean correctPassword : new boolean[]{false, true}) {
            AccountRepository accounts = mock(AccountRepository.class);
            PasswordService passwords = mock(PasswordService.class);
            RateLimitService limits = mock(RateLimitService.class);
            SecurityService security = mock(SecurityService.class);
            UUID uuid = UUID.randomUUID();
            Account account = Account.createNew(uuid, "Player", "player", "hash");
            account.recordFailedAttempt(1, 900, Instant.now());

            when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
            when(limits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
            when(limits.recordFailedLoginAttempt(anyString(), any())).thenReturn(CompletableFuture.completedFuture(null));
            when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString()))
                    .thenReturn(CompletableFuture.completedFuture(null));
            when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
            when(passwords.verifyPasswordAsync(any(), eq("hash")))
                    .thenReturn(CompletableFuture.completedFuture(correctPassword));

            LoginService service = new LoginService(accounts, passwords, limits,
                    mock(SessionService.class), security, 5, 900);

            // Same result, same side effects: a lock must not confirm a guessed password.
            assertEquals(AuthResult.ACCOUNT_LOCKED,
                    service.login(uuid, "Player", "guess".toCharArray(), new byte[]{1}).join());
            verify(passwords).verifyPasswordAsync(any(), eq("hash"));
            verify(limits).recordFailedLoginAttempt("player", new byte[]{1});
            verify(security).logLoginAttempt(account.getId(), new byte[]{1}, false, "ACCOUNT_LOCKED");
            verify(accounts, never()).incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any());
            verify(accounts, never()).resetFailedAttemptsAtomic(any(), any(), any());
        }
    }

    @Test
    void theFailureThatLocksTheAccountIsAudited() {
        for (int count : new int[]{4, 5}) {
            AccountRepository accounts = mock(AccountRepository.class);
            PasswordService passwords = mock(PasswordService.class);
            RateLimitService limits = mock(RateLimitService.class);
            SecurityService security = mock(SecurityService.class);
            UUID uuid = UUID.randomUUID();
            Instant now = Instant.now();
            Account account = new Account(7L, uuid, "Player", "player", "hash",
                    io.github.touchfalls.authsecured.domain.account.AccountStatus.ACTIVE,
                    0, null, now, now, null, now);

            when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
            when(limits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
            when(limits.recordFailedLoginAttempt(anyString(), any())).thenReturn(CompletableFuture.completedFuture(null));
            when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString()))
                    .thenReturn(CompletableFuture.completedFuture(null));
            when(security.logSecurityEvent(any(), any(), any(), anyString()))
                    .thenReturn(CompletableFuture.completedFuture(null));
            when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
            when(accounts.incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any()))
                    .thenReturn(CompletableFuture.completedFuture(count));
            when(passwords.verifyPasswordAsync(any(), eq("hash"))).thenReturn(CompletableFuture.completedFuture(false));

            LoginService service = new LoginService(accounts, passwords, limits,
                    mock(SessionService.class), security, 5, 900);

            assertEquals(AuthResult.INVALID_PASSWORD,
                    service.login(uuid, "Player", "guess".toCharArray(), new byte[]{1}).join());
            verify(security, times(count == 5 ? 1 : 0)).logSecurityEvent(7L,
                    io.github.touchfalls.authsecured.domain.security.SecurityEventType.ACCOUNT_LOCKED,
                    new byte[]{1}, "{}");
        }
    }

    @Test
    void failuresWithoutAnAccountNeverCountAgainstTheNamedAccount() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        RateLimitService limits = mock(RateLimitService.class);
        SecurityService security = mock(SecurityService.class);
        UUID attackerUuid = UUID.randomUUID(); // offline UUID of "sTeve", not of the real "Steve"

        when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.recordFailedLoginAttempt(anyString(), any())).thenReturn(CompletableFuture.completedFuture(null));
        when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        when(accounts.findByUuid(attackerUuid)).thenReturn(CompletableFuture.completedFuture(Optional.empty()));
        doReturn(CompletableFuture.completedFuture(null)).when(passwords).verifyDummyAsync(any());

        var notifier = mock(SecurityNotifier.class);
        LoginService service = new LoginService(accounts, passwords, limits,
                mock(SessionService.class), security, 5, 900, notifier);

        assertEquals(AuthResult.INVALID_PASSWORD,
                service.login(attackerUuid, "sTeve", "guess".toCharArray(), new byte[]{1}).join());
        verifyNoInteractions(notifier);
        verify(limits, never()).recordFailedLoginAttempt(eq("steve"), any());
        verify(limits, never()).isAccountRateLimited("steve");
        verify(limits).recordFailedLoginAttempt("", new byte[]{1});
    }

    @Test
    void secondLoginWhileOneIsHashingIsRejectedUntilTheFirstFinishes() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        RateLimitService limits = mock(RateLimitService.class);
        SecurityService security = mock(SecurityService.class);
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        CompletableFuture<Boolean> hashing = new CompletableFuture<>();

        when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.recordFailedLoginAttempt(anyString(), any())).thenReturn(CompletableFuture.completedFuture(null));
        when(limits.recordSuccessfulLogin(anyString())).thenReturn(CompletableFuture.completedFuture(null));
        when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(accounts.incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any()))
                .thenReturn(CompletableFuture.completedFuture(1));
        when(passwords.verifyPasswordAsync(any(), eq("hash"))).thenReturn(hashing);

        LoginService service = new LoginService(accounts, passwords, limits,
                mock(SessionService.class), security, 5, 900);

        CompletableFuture<LoginService.CredentialCheck> first =
                service.verifyCredentials(uuid, "Player", "a".toCharArray(), new byte[]{1});
        assertEquals(AuthResult.RATE_LIMITED,
                service.verifyCredentials(uuid, "Player", "b".toCharArray(), new byte[]{1}).join().result());
        verify(passwords, times(1)).verifyPasswordAsync(any(), eq("hash"));

        hashing.complete(false);
        assertEquals(AuthResult.INVALID_PASSWORD, first.join().result());

        when(passwords.verifyPasswordAsync(any(), eq("hash"))).thenReturn(CompletableFuture.completedFuture(false));
        assertEquals(AuthResult.INVALID_PASSWORD,
                service.verifyCredentials(uuid, "Player", "c".toCharArray(), new byte[]{1}).join().result());
    }

    @Test
    void oneAddressCannotHoldMoreThanItsShareOfRunningChecks() {
        RateLimitService limits = mock(RateLimitService.class);
        CompletableFuture<Boolean> stuck = new CompletableFuture<>();
        when(limits.isIpRateLimited(any())).thenReturn(stuck);
        LoginService service = new LoginService(mock(AccountRepository.class), mock(PasswordService.class),
                limits, mock(SessionService.class), mock(SecurityService.class), 5, 900);
        byte[] flooding = {1};

        for (int i = 0; i < 32; i++) {
            org.junit.jupiter.api.Assertions.assertFalse(service.verifyCredentials(
                    UUID.randomUUID(), "Bot" + i, "guess".toCharArray(), flooding).isDone());
        }
        assertEquals(AuthResult.RATE_LIMITED, service.verifyCredentials(
                UUID.randomUUID(), "Bot32", "guess".toCharArray(), flooding).join().result());
        org.junit.jupiter.api.Assertions.assertFalse(service.verifyCredentials(
                UUID.randomUUID(), "Player", "secret".toCharArray(), new byte[]{2}).isDone(),
                "another address is not affected");

        stuck.completeExceptionally(new IllegalStateException("done"));
        when(limits.isIpRateLimited(any())).thenReturn(new CompletableFuture<>());
        org.junit.jupiter.api.Assertions.assertFalse(service.verifyCredentials(
                UUID.randomUUID(), "Bot33", "guess".toCharArray(), flooding).isDone(),
                "the share is free again once the checks end");
    }

    @Test
    void loginFromADifferentAddressThanLastTimeIsReported() {
        for (byte[] previous : new byte[][]{new byte[]{9}, new byte[]{1}, null}) {
            AccountRepository accounts = mock(AccountRepository.class);
            PasswordService passwords = mock(PasswordService.class);
            RateLimitService limits = mock(RateLimitService.class);
            SecurityService security = mock(SecurityService.class);
            SessionService sessions = mock(SessionService.class);
            UUID uuid = UUID.randomUUID();
            Account account = Account.createNew(uuid, "Player", "player", "hash");

            when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
            when(limits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
            when(limits.recordSuccessfulLogin(anyString())).thenReturn(CompletableFuture.completedFuture(null));
            when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString()))
                    .thenReturn(CompletableFuture.completedFuture(null));
            when(security.logSecurityEvent(any(), any(), any(), anyString()))
                    .thenReturn(CompletableFuture.completedFuture(null));
            when(sessions.createSession(any(), any(), any(), anyString(), any())).thenReturn(CompletableFuture.completedFuture(
                    io.github.touchfalls.authsecured.domain.session.Session.create(1L, uuid, "s", 60)));
            when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
            when(accounts.resetFailedAttemptsAtomic(any(), any(), any())).thenReturn(CompletableFuture.completedFuture(true));
            when(accounts.exchangeLastLoginIpHash(any(), any()))
                    .thenReturn(CompletableFuture.completedFuture(Optional.ofNullable(previous)));
            when(passwords.verifyPasswordAsync(any(), eq("hash"))).thenReturn(CompletableFuture.completedFuture(true));

            SecurityNotifier notifier = mock(SecurityNotifier.class);
            LoginService service = new LoginService(accounts, passwords, limits, sessions, security, 5, 900, notifier);

            AuthResult expected = previous != null && previous[0] == 9
                    ? AuthResult.SUCCESS_NEW_ADDRESS : AuthResult.SUCCESS;
            assertEquals(expected, service.login(uuid, "Player", "pw".toCharArray(), new byte[]{1}).join());
            verify(notifier, times(expected == AuthResult.SUCCESS_NEW_ADDRESS ? 1 : 0)).newAddress("Player");
        }
    }

    @Test
    void passwordAloneDoesNotLogInAnAccountWithAnAuthenticator() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        RateLimitService limits = mock(RateLimitService.class);
        SecurityService security = mock(SecurityService.class);
        SessionService sessions = mock(SessionService.class);
        io.github.touchfalls.authsecured.ports.TotpRepository totp = mock(io.github.touchfalls.authsecured.ports.TotpRepository.class);
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");

        when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
        when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(passwords.verifyPasswordAsync(any(), eq("hash"))).thenReturn(CompletableFuture.completedFuture(true));
        when(totp.find(any())).thenReturn(CompletableFuture.completedFuture(Optional.of(
                new io.github.touchfalls.authsecured.ports.TotpRepository.State(new byte[]{1}, true, 0, java.util.List.of()))));

        LoginService service = new LoginService(accounts, passwords, limits, sessions, security, 5, 900);
        service.enableTwoFactor(totp);

        assertEquals(AuthResult.TWO_FACTOR_REQUIRED,
                service.login(uuid, "Player", "pw".toCharArray(), new byte[]{1}).join());
        verify(sessions, never()).createSession(any(), any(), any(), anyString(), any());
        verify(accounts, never()).resetFailedAttemptsAtomic(any(), any(), any());

        when(totp.find(any())).thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db down")));
        assertEquals(AuthResult.INTERNAL_ERROR,
                service.login(uuid, "Player", "pw".toCharArray(), new byte[]{1}).join(),
                "a failed lookup must deny the login, not skip the second factor");
    }

    @Test
    void loginWithDetailsReportsPreviousFailedAttempts() {
        AccountRepository accounts = mock(AccountRepository.class);
        PasswordService passwords = mock(PasswordService.class);
        RateLimitService limits = mock(RateLimitService.class);
        SecurityService security = mock(SecurityService.class);
        SessionService sessions = mock(SessionService.class);
        UUID uuid = UUID.randomUUID();
        Instant now = Instant.now();
        Account account = new Account(5L, uuid, "Player", "player", "hash",
                io.github.touchfalls.authsecured.domain.account.AccountStatus.ACTIVE,
                3, null, now, now, null, now);

        when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.recordSuccessfulLogin(anyString())).thenReturn(CompletableFuture.completedFuture(null));
        when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        when(security.logSecurityEvent(any(), any(), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        when(sessions.createSession(any(), any(), any(), anyString(), any())).thenReturn(CompletableFuture.completedFuture(
                io.github.touchfalls.authsecured.domain.session.Session.create(5L, uuid, "s", 60)));
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(accounts.resetFailedAttemptsAtomic(any(), any(), any())).thenReturn(CompletableFuture.completedFuture(true));
        when(accounts.exchangeLastLoginIpHash(any(), any())).thenReturn(CompletableFuture.completedFuture(Optional.empty()));
        when(passwords.verifyPasswordAsync(any(), eq("hash"))).thenReturn(CompletableFuture.completedFuture(true));

        LoginService service = new LoginService(accounts, passwords, limits, sessions, security, 5, 900);
        LoginService.LoginOutcome outcome = service.loginWithDetails(uuid, "Player", "pw".toCharArray(), new byte[]{1}).join();

        assertEquals(AuthResult.SUCCESS, outcome.result());
        assertEquals(3, outcome.failedAttempts());
    }
}
