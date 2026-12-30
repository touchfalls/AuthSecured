package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.application.*;
import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.account.AccountStatus;
import io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AuthServiceUnlockAndTemporaryPasswordTest {

    @Test
    void unlockClearsTheRateLimitLockSoTheAdminActionTakesEffectImmediately() {
        AccountRepository accounts = mock(AccountRepository.class);
        LoginService login = mock(LoginService.class);
        SecurityService security = mock(SecurityService.class);
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        when(accounts.findByUsernameNormalized("player")).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(accounts.unlock(eq(account.getId()), any())).thenReturn(CompletableFuture.completedFuture(true));
        when(login.clearRateLimit("player")).thenReturn(CompletableFuture.completedFuture(null));
        when(security.logSecurityEvent(any(), eq(SecurityEventType.ACCOUNT_UNLOCKED), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));

        AuthService service = new AuthService(mock(RegistrationService.class), login,
                mock(PasswordService.class), mock(SessionService.class), security, accounts);

        assertTrue(service.unlockAccount("Player", null).join());
        // Without this, a player an admin just unlocked could still be told "too many attempts".
        verify(login).clearRateLimit("player");
    }

    @Test
    void issuedTemporaryPasswordIsStillDeliveredWhenClearingRedisFails() {
        AccountRepository accounts = mock(AccountRepository.class);
        LoginService login = mock(LoginService.class);
        PasswordService passwords = mock(PasswordService.class);
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        when(accounts.findByUsernameNormalized("player")).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(passwords.hashPasswordAsync(any())).thenReturn(CompletableFuture.completedFuture("temp-hash"));
        when(accounts.updatePasswordHash(eq(account.getId()), eq("hash"), eq("temp-hash"), any(), isNotNull()))
                .thenReturn(CompletableFuture.completedFuture(new AccountRepository.PasswordUpdate(true, false)));
        when(login.clearRateLimit("player")).thenReturn(CompletableFuture.failedFuture(new IllegalStateException("offline")));
        when(security.logSecurityEvent(any(), eq(SecurityEventType.TEMPORARY_PASSWORD_ISSUED), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));

        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, sessions, security, accounts);

        TemporaryPasswordReset reset = service.issueTemporaryPassword("Player", 18, 900, null).join();
        assertEquals(18, reset.copyPassword().length);
        // Lets the caller end the in-game authentication of the account owner.
        assertEquals(uuid, reset.getPlayerUuid());
        verify(login).clearRateLimit("player");
    }

    @Test
    void unregisterAccountReportsTheOwnerOfTheDeletedAccount() {
        AccountRepository accounts = mock(AccountRepository.class);
        SessionService sessions = mock(SessionService.class);
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        when(accounts.findByUsernameNormalized("player")).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(accounts.findByUsernameNormalized("missing")).thenReturn(CompletableFuture.completedFuture(Optional.empty()));
        when(accounts.delete(account.getId())).thenReturn(CompletableFuture.completedFuture(true));

        SecurityService security = mock(SecurityService.class);
        when(security.logSecurityEvent(any(), any(), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        UUID admin = UUID.randomUUID();

        LoginService login = mock(LoginService.class);
        when(login.clearRateLimit("player")).thenReturn(CompletableFuture.completedFuture(null));
        AuthService service = new AuthService(mock(RegistrationService.class), login,
                mock(PasswordService.class), sessions, security, accounts);

        assertEquals(Optional.of(uuid), service.unregisterAccount("Player", admin).join());
        assertEquals(Optional.empty(), service.unregisterAccount("missing", admin).join());
        verify(sessions).forgetSaved(uuid, account.getId());
        verify(login).clearRateLimit("player");
        // Deleting an account used to leave no trace of who did it, or that it happened at all.
        verify(security).logSecurityEvent(null, SecurityEventType.ADMIN_ACTION, null,
                "{\"actor\":\"" + admin + "\",\"unregistered\":\"player\"}");
    }

    @Test
    void temporaryPasswordNotifiesCommitImmediatelyAndSurvivesDelayedOrFailingPostCommitSteps() {
        AccountRepository accounts = mock(AccountRepository.class);
        LoginService login = mock(LoginService.class);
        PasswordService passwords = mock(PasswordService.class);
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        PlatformLogger logger = mock(PlatformLogger.class);
        UUID uuid = UUID.randomUUID();
        Instant now = Instant.now();
        Account account = new Account(1L, uuid, "Player", "player", "hash",
                AccountStatus.ACTIVE, 0, null, now, now, null, now);

        CompletableFuture<Void> twoFactorAudit = new CompletableFuture<>();
        CompletableFuture<Void> redisClear = new CompletableFuture<>();
        CompletableFuture<Void> issuedAudit = new CompletableFuture<>();
        when(accounts.findByUsernameNormalized("player")).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(passwords.hashPasswordAsync(any())).thenReturn(CompletableFuture.completedFuture("temp-hash"));
        when(accounts.updatePasswordHash(eq(1L), eq("hash"), eq("temp-hash"), any(), isNotNull()))
                .thenReturn(CompletableFuture.completedFuture(new AccountRepository.PasswordUpdate(true, true)));
        when(security.logSecurityEvent(eq(1L), eq(SecurityEventType.TWO_FACTOR_DISABLED), isNull(), anyString()))
                .thenReturn(twoFactorAudit);
        when(login.clearRateLimit("player")).thenReturn(redisClear);
        when(security.logSecurityEvent(eq(1L), eq(SecurityEventType.TEMPORARY_PASSWORD_ISSUED), isNull(), anyString()))
                .thenReturn(issuedAudit);

        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, sessions, security, accounts, logger);
        AtomicReference<UUID> committed = new AtomicReference<>();

        CompletableFuture<TemporaryPasswordReset> future =
                service.issueTemporaryPassword("Player", 18, 900, null, committed::set);

        assertEquals(uuid, committed.get());
        assertFalse(future.isDone());

        twoFactorAudit.completeExceptionally(new IllegalStateException("2fa audit offline"));
        assertFalse(future.isDone());
        redisClear.completeExceptionally(new IllegalStateException("redis offline"));
        assertFalse(future.isDone());
        issuedAudit.completeExceptionally(new IllegalStateException("audit offline"));

        TemporaryPasswordReset reset = future.join();
        assertNotNull(reset);
        assertEquals(uuid, reset.getPlayerUuid());
        char[] password = reset.copyPassword();
        assertEquals(18, password.length);
        assertEquals(-1, new String(password).indexOf('\0'));
        reset.destroy();
        verify(logger, times(3)).warning(anyString());
        verify(logger, never()).severe(anyString());
    }

    @Test
    void temporaryPasswordNeverNotifiesCommitWhenDatabaseUpdateFailsOrRaces() {
        AccountRepository accounts = mock(AccountRepository.class);
        LoginService login = mock(LoginService.class);
        PasswordService passwords = mock(PasswordService.class);
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        UUID uuid = UUID.randomUUID();
        Instant now = Instant.now();
        Account account = new Account(1L, uuid, "Player", "player", "hash",
                AccountStatus.ACTIVE, 0, null, now, now, null, now);
        when(accounts.findByUsernameNormalized("player")).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(passwords.hashPasswordAsync(any())).thenReturn(CompletableFuture.completedFuture("temp-hash"));
        when(accounts.updatePasswordHash(eq(1L), eq("hash"), eq("temp-hash"), any(), isNotNull()))
                .thenReturn(CompletableFuture.completedFuture(new AccountRepository.PasswordUpdate(false, false)))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db rollback")));

        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, sessions, security, accounts);
        AtomicInteger commits = new AtomicInteger();

        assertThrows(CompletionException.class,
                () -> service.issueTemporaryPassword("Player", 18, 900, null, id -> commits.incrementAndGet()).join());
        assertThrows(CompletionException.class,
                () -> service.issueTemporaryPassword("Player", 18, 900, null, id -> commits.incrementAndGet()).join());

        assertEquals(0, commits.get());
        verifyNoInteractions(sessions, login, security);
    }

    @Test
    void unregisterNotifiesCommitImmediatelyAndSurvivesDelayedOrFailingPostCommitSteps() {
        AccountRepository accounts = mock(AccountRepository.class);
        LoginService login = mock(LoginService.class);
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        PlatformLogger logger = mock(PlatformLogger.class);
        UUID uuid = UUID.randomUUID();
        Instant now = Instant.now();
        Account account = new Account(1L, uuid, "Player", "player", "hash",
                AccountStatus.ACTIVE, 0, null, now, now, null, now);

        CompletableFuture<Void> redisClear = new CompletableFuture<>();
        CompletableFuture<Void> audit = new CompletableFuture<>();
        when(accounts.findByUsernameNormalized("player")).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(accounts.delete(1L)).thenReturn(CompletableFuture.completedFuture(true));
        when(login.clearRateLimit("player")).thenReturn(redisClear);
        when(security.logSecurityEvent(isNull(), eq(SecurityEventType.ADMIN_ACTION), isNull(), anyString()))
                .thenReturn(audit);

        AuthService service = new AuthService(mock(RegistrationService.class), login,
                mock(PasswordService.class), sessions, security, accounts, logger);
        AtomicReference<UUID> committed = new AtomicReference<>();

        CompletableFuture<Optional<UUID>> future = service.unregisterAccount("Player", null, committed::set);

        assertEquals(uuid, committed.get());
        assertFalse(future.isDone());
        verify(sessions).forgetSaved(uuid, 1L);

        redisClear.completeExceptionally(new IllegalStateException("redis offline"));
        assertFalse(future.isDone());
        audit.completeExceptionally(new IllegalStateException("audit offline"));

        assertEquals(Optional.of(uuid), future.join());
        verify(logger, times(2)).warning(anyString());
        verify(logger, never()).severe(anyString());
    }

    @Test
    void unregisterNeverNotifiesCommitWhenDatabaseDeleteFails() {
        AccountRepository accounts = mock(AccountRepository.class);
        LoginService login = mock(LoginService.class);
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        UUID uuid = UUID.randomUUID();
        Instant now = Instant.now();
        Account account = new Account(1L, uuid, "Player", "player", "hash",
                AccountStatus.ACTIVE, 0, null, now, now, null, now);
        when(accounts.findByUsernameNormalized("player")).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(accounts.delete(1L)).thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db rollback")));

        AuthService service = new AuthService(mock(RegistrationService.class), login,
                mock(PasswordService.class), sessions, security, accounts);
        AtomicInteger commits = new AtomicInteger();

        assertThrows(CompletionException.class,
                () -> service.unregisterAccount("Player", null, id -> commits.incrementAndGet()).join());

        assertEquals(0, commits.get());
        verify(sessions, never()).forgetSaved(any(), any());
        verifyNoInteractions(login, security);
    }

    @Test
    void unregisterOfStaleAccountIdReturnsEmptyWithoutRevokingRecreatedAccount() {
        AccountRepository accounts = mock(AccountRepository.class);
        LoginService login = mock(LoginService.class);
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        UUID uuid = UUID.randomUUID();
        Instant now = Instant.now();
        Account staleAccount = new Account(1L, uuid, "Player", "player", "hash",
                AccountStatus.ACTIVE, 0, null, now, now, null, now);
        when(accounts.findByUsernameNormalized("player"))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(staleAccount)));
        // Account id=1 was already deleted and recreated as id=2 with the same UUID.
        when(accounts.delete(1L)).thenReturn(CompletableFuture.completedFuture(false));

        AuthService service = new AuthService(mock(RegistrationService.class), login,
                mock(PasswordService.class), sessions, security, accounts);
        AtomicInteger commits = new AtomicInteger();

        assertEquals(Optional.empty(), service.unregisterAccount("Player", null, id -> commits.incrementAndGet()).join());

        verify(accounts).delete(1L);
        assertEquals(0, commits.get());
        verify(sessions, never()).forgetSaved(any(), any());
        verifyNoInteractions(login, security);
    }

    @Test
    void nullCommitCallbackDoesNotFailOrLogSevereError() {
        AccountRepository accounts = mock(AccountRepository.class);
        LoginService login = mock(LoginService.class);
        PasswordService passwords = mock(PasswordService.class);
        SessionService sessions = mock(SessionService.class);
        SecurityService security = mock(SecurityService.class);
        PlatformLogger logger = mock(PlatformLogger.class);
        UUID uuid = UUID.randomUUID();
        Instant now = Instant.now();
        Account account = new Account(1L, uuid, "Player", "player", "hash",
                AccountStatus.ACTIVE, 0, null, now, now, null, now);
        when(accounts.findByUsernameNormalized("player")).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(passwords.hashPasswordAsync(any())).thenReturn(CompletableFuture.completedFuture("temp-hash"));
        when(accounts.updatePasswordHash(eq(1L), eq("hash"), eq("temp-hash"), any(), isNotNull()))
                .thenReturn(CompletableFuture.completedFuture(new AccountRepository.PasswordUpdate(true, false)));
        when(accounts.delete(1L)).thenReturn(CompletableFuture.completedFuture(true));
        when(login.clearRateLimit("player")).thenReturn(CompletableFuture.completedFuture(null));
        when(security.logSecurityEvent(any(), any(), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));

        AuthService service = new AuthService(mock(RegistrationService.class), login,
                passwords, sessions, security, accounts, logger);

        TemporaryPasswordReset reset = service.issueTemporaryPassword("Player", 18, 900, null, null).join();
        assertNotNull(reset);
        reset.destroy();
        assertEquals(Optional.of(uuid), service.unregisterAccount("Player", null, null).join());
        verify(logger, never()).severe(anyString());
    }

    @Test
    void unlockStillSucceedsWhenRedisOrAuditFailsAfterCommit() {
        AccountRepository accounts = mock(AccountRepository.class);
        LoginService login = mock(LoginService.class);
        SecurityService security = mock(SecurityService.class);
        PlatformLogger logger = mock(PlatformLogger.class);
        UUID uuid = UUID.randomUUID();
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        when(accounts.findByUsernameNormalized("player")).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(accounts.unlock(eq(account.getId()), any())).thenReturn(CompletableFuture.completedFuture(true));
        when(login.clearRateLimit("player")).thenReturn(CompletableFuture.failedFuture(new IllegalStateException("redis down")));
        when(security.logSecurityEvent(eq(account.getId()), eq(SecurityEventType.ACCOUNT_UNLOCKED), isNull(), anyString()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("audit down")));

        AuthService service = new AuthService(mock(RegistrationService.class), login,
                mock(PasswordService.class), mock(SessionService.class), security, accounts, logger);

        assertTrue(service.unlockAccount("Player", null).join());
        verify(login).clearRateLimit("player");
        verify(security).logSecurityEvent(eq(account.getId()), eq(SecurityEventType.ACCOUNT_UNLOCKED), isNull(), anyString());
        verify(logger, times(2)).warning(anyString());
    }
}
