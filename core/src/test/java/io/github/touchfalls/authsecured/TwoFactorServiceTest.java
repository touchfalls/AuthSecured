package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.application.*;
import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.infrastructure.security.TotpService;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.SecurityNotifier;
import io.github.touchfalls.authsecured.ports.TotpRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class TwoFactorServiceTest {

    /** Just enough of the repository contract for these tests. */
    private static final class MemoryTotpRepository implements TotpRepository {
        byte[] secret;
        boolean enabled;
        long lastStep;
        List<String> backup = new ArrayList<>();

        public CompletableFuture<Optional<State>> find(Long id) {
            return CompletableFuture.completedFuture(secret == null ? Optional.empty()
                    : Optional.of(new State(secret, enabled, lastStep, List.copyOf(backup))));
        }
        public CompletableFuture<Boolean> savePending(Long id, byte[] encrypted) {
            if (enabled) return CompletableFuture.completedFuture(false);
            secret = encrypted; enabled = false; lastStep = 0; backup = new ArrayList<>();
            return CompletableFuture.completedFuture(true);
        }
        public CompletableFuture<Boolean> enable(Long id, byte[] expectedSecret, long step, List<String> hashes) {
            if (enabled || !java.util.Arrays.equals(secret, expectedSecret)) return CompletableFuture.completedFuture(false);
            enabled = true; lastStep = step; backup = new ArrayList<>(hashes);
            return CompletableFuture.completedFuture(true);
        }
        public CompletableFuture<Boolean> useStep(Long id, byte[] expectedSecret, long step) {
            if (!enabled || !java.util.Arrays.equals(secret, expectedSecret) || step <= lastStep) return CompletableFuture.completedFuture(false);
            lastStep = step;
            return CompletableFuture.completedFuture(true);
        }
        public CompletableFuture<Boolean> consumeBackupCode(Long id, String hash) {
            return CompletableFuture.completedFuture(backup.remove(hash));
        }
        public CompletableFuture<Boolean> replaceBackupCodes(Long id, byte[] expectedSecret, long step, List<String> hashes) {
            if (!enabled || !java.util.Arrays.equals(secret, expectedSecret) || step <= lastStep) return CompletableFuture.completedFuture(false);
            lastStep = step;
            backup = new ArrayList<>(hashes);
            return CompletableFuture.completedFuture(true);
        }
        public CompletableFuture<Boolean> disable(Long id) {
            boolean wasEnabled = enabled;
            secret = null; enabled = false; backup = new ArrayList<>();
            return CompletableFuture.completedFuture(wasEnabled);
        }
    }

    private final TotpService totp = new TotpService(new byte[32], new byte[32]);
    private final UUID uuid = UUID.randomUUID();
    private final byte[] ip = {1};
    private MemoryTotpRepository repository;
    private AccountRepository accounts;
    private RateLimitService limits;
    private SecurityNotifier notifier;
    private LoginService login;
    private TwoFactorService service;

    @BeforeEach
    void setUp() {
        repository = new MemoryTotpRepository();
        accounts = mock(AccountRepository.class);
        limits = mock(RateLimitService.class);
        notifier = mock(SecurityNotifier.class);
        SecurityService security = mock(SecurityService.class);
        Account account = Account.createNew(uuid, "Player", "player", "hash");
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(account)));
        when(accounts.incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any()))
                .thenReturn(CompletableFuture.completedFuture(1));
        when(limits.getAccountWindowSeconds()).thenReturn(600L);
        when(limits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
        when(limits.recordFailedLoginAttempt(anyString(), any())).thenReturn(CompletableFuture.completedFuture(null));
        when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        when(security.logSecurityEvent(any(), any(), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));
        login = spy(new LoginService(accounts, mock(PasswordService.class), limits, mock(SessionService.class),
                security, 5, 900, notifier));
        doReturn(CompletableFuture.completedFuture(false)).when(login).completeLogin(any(), any());
        service = new TwoFactorService(accounts, repository, totp, limits, security, login);
    }

    private String currentCode() {
        return TotpService.codeAt(totp.decrypt(repository.secret), TotpService.stepAt(System.currentTimeMillis()));
    }

    private List<String> enable() {
        service.beginSetup(uuid).join();
        return service.confirmSetup(uuid, currentCode(), ip).join().backupCodes();
    }

    @Test
    void setupStaysOffUntilAValidCodeConfirmsIt() {
        TwoFactorService.Outcome started = service.beginSetup(uuid).join();

        assertEquals(TwoFactorService.Status.OK, started.status());
        assertTrue(started.uri().startsWith("otpauth://totp/AuthSecured:Player?secret=" + started.secret()));
        assertFalse(service.isEnabled(uuid).join());

        assertEquals(TwoFactorService.Status.INVALID_CODE, service.confirmSetup(uuid, "000000", ip).join().status());
        assertFalse(service.isEnabled(uuid).join());

        TwoFactorService.Outcome confirmed = service.confirmSetup(uuid, currentCode(), ip).join();
        assertEquals(TwoFactorService.Status.OK, confirmed.status());
        assertEquals(8, confirmed.backupCodes().size());
        assertTrue(service.isEnabled(uuid).join());
        assertEquals(TwoFactorService.Status.ALREADY_ENABLED, service.beginSetup(uuid).join().status());
    }

    @Test
    void aWrongCodeCountsAsAFailedAttemptAndNeverLogsIn() {
        enable();

        assertEquals(TwoFactorService.Status.INVALID_CODE, service.verifyLogin(uuid, "123456", ip).join().status());

        verify(accounts).incrementFailedAttemptsAtomic(any(), eq(5), eq(900L), eq(600L), any());
        verify(limits).recordFailedLoginAttempt("player", ip);
        verify(notifier).loginFailure("Player", "INVALID_TWO_FACTOR_CODE");
        verify(login, never()).completeLogin(any(), any());
    }

    @Test
    void aValidCodeCompletesTheLoginOnceOnly() {
        enable();
        repository.lastStep = 0; // the code used to confirm must not block the first login
        String code = currentCode();

        assertEquals(TwoFactorService.Status.OK, service.verifyLogin(uuid, code, ip).join().status());
        verify(login).completeLogin(any(), eq(ip));

        assertEquals(TwoFactorService.Status.INVALID_CODE, service.verifyLogin(uuid, code, ip).join().status(),
                "the same code cannot be replayed");
    }

    @Test
    void aBackupCodeWorksOnceAndDisableNeedsACode() {
        List<String> backup = enable();

        assertEquals(TwoFactorService.Status.OK, service.verifyLogin(uuid, backup.get(0).toLowerCase(), ip).join().status());
        assertEquals(TwoFactorService.Status.INVALID_CODE, service.verifyLogin(uuid, backup.get(0), ip).join().status());

        assertEquals(TwoFactorService.Status.INVALID_CODE, service.disable(uuid, "000000", ip).join().status());
        assertTrue(service.isEnabled(uuid).join());
        assertEquals(TwoFactorService.Status.OK, service.disable(uuid, backup.get(1), ip).join().status());
        assertFalse(service.isEnabled(uuid).join());
        assertEquals(TwoFactorService.Status.NOT_ENABLED, service.verifyLogin(uuid, "123456", ip).join().status());
    }

    @Test
    void anAdministratorResetSwitchesTheAuthenticatorOff() {
        enable();

        service.resetForRecovery(0L).join();

        assertFalse(service.isEnabled(uuid).join());
    }

    @Test
    void aSecondCodeIsRefusedWhileTheFirstIsStillBeingChecked() {
        enable();
        CompletableFuture<Boolean> slow = new CompletableFuture<>();
        when(limits.isIpRateLimited(any())).thenReturn(slow).thenReturn(CompletableFuture.completedFuture(false));

        CompletableFuture<TwoFactorService.Outcome> first = service.verifyLogin(uuid, "123456", ip);
        assertEquals(TwoFactorService.Status.RATE_LIMITED, service.verifyLogin(uuid, "654321", ip).join().status());
        verify(accounts, never()).incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any());

        slow.complete(false);
        assertEquals(TwoFactorService.Status.INVALID_CODE, first.join().status());
        assertEquals(TwoFactorService.Status.INVALID_CODE, service.verifyLogin(uuid, "654321", ip).join().status(),
                "the guard is released once the first check ends");
    }

    @Test
    void regenerateRequiresAuthenticatorCodeAndInvalidatesOldBackupCodes() {
        List<String> original = enable();
        assertEquals(new TwoFactorService.StatusInfo(true, 8), service.getStatus(uuid).join());

        // A backup code must not be accepted to regenerate backup codes.
        assertEquals(TwoFactorService.Status.INVALID_CODE,
                service.regenerateBackupCodes(uuid, original.get(0), ip).join().status());
        assertEquals(8, service.getStatus(uuid).join().backupCodesRemaining());

        // Using a backup code decrements the remaining count and reports it on login.
        TwoFactorService.Outcome backupLogin = service.verifyLogin(uuid, original.get(0), ip).join();
        assertEquals(TwoFactorService.Status.OK, backupLogin.status());
        assertEquals(7, backupLogin.remainingBackupCodes());
        assertEquals(7, service.getStatus(uuid).join().backupCodesRemaining());

        // Confirming with an authenticator TOTP code issues 8 fresh codes and invalidates old ones.
        repository.lastStep = 0;
        String totpCode = currentCode();
        TwoFactorService.Outcome regenerated = service.regenerateBackupCodes(uuid, totpCode, ip).join();
        assertEquals(TwoFactorService.Status.OK, regenerated.status());
        assertEquals(8, regenerated.backupCodes().size());
        assertEquals(8, service.getStatus(uuid).join().backupCodesRemaining());
        assertEquals(TwoFactorService.Status.INVALID_CODE,
                service.regenerateBackupCodes(uuid, totpCode, ip).join().status(),
                "the same TOTP code cannot regenerate twice");
        assertEquals(TwoFactorService.Status.INVALID_CODE,
                service.verifyLogin(uuid, original.get(1), ip).join().status(),
                "old backup codes are invalidated");
        assertEquals(TwoFactorService.Status.OK,
                service.verifyLogin(uuid, regenerated.backupCodes().get(0), ip).join().status(),
                "new backup codes work");
    }

    @Test
    void verifyLoginReportsPreviousFailedAttempts() {
        enable();
        repository.lastStep = 0;
        java.time.Instant now = java.time.Instant.now();
        Account withFailures = new Account(1L, uuid, "Player", "player", "hash",
                io.github.touchfalls.authsecured.domain.account.AccountStatus.ACTIVE,
                2, null, now, now, null, now);
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(withFailures)));

        TwoFactorService.Outcome outcome = service.verifyLogin(uuid, currentCode(), ip).join();

        assertEquals(TwoFactorService.Status.OK, outcome.status());
        assertEquals(2, outcome.previousFailedAttempts());
    }

    @Test
    void limitsAndLocksStopTheCheckBeforeAnyCodeIsTried() {
        enable();
        when(limits.isAccountRateLimited("player")).thenReturn(CompletableFuture.completedFuture(true));

        assertEquals(TwoFactorService.Status.RATE_LIMITED, service.verifyLogin(uuid, currentCode(), ip).join().status());
        verify(login, never()).completeLogin(any(), any());
    }
}
