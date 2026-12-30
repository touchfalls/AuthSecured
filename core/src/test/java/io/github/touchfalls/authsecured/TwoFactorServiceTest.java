package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.application.*;
import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.infrastructure.security.TotpService;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.SecurityNotifier;
import io.github.touchfalls.authsecured.ports.TotpRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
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
        Instant currentPasswordChangedAt;
        List<String> backup = new ArrayList<>();

        public CompletableFuture<Optional<State>> find(Long id) {
            return CompletableFuture.completedFuture(secret == null ? Optional.empty()
                    : Optional.of(new State(secret, enabled, lastStep, List.copyOf(backup))));
        }
        public CompletableFuture<Boolean> savePending(Long id, byte[] expectedPreviousSecret,
                                                      byte[] encrypted, Instant passwordChangedAt) {
            if (enabled || !java.util.Arrays.equals(secret, expectedPreviousSecret)
                    || (currentPasswordChangedAt != null && !currentPasswordChangedAt.equals(passwordChangedAt))) {
                return CompletableFuture.completedFuture(false);
            }
            secret = encrypted; enabled = false; lastStep = 0; backup = new ArrayList<>();
            return CompletableFuture.completedFuture(true);
        }
        public CompletableFuture<Boolean> enable(Long id, byte[] expectedSecret, Instant passwordChangedAt,
                                                 long step, List<String> hashes) {
            if (enabled || !java.util.Arrays.equals(secret, expectedSecret)
                    || (currentPasswordChangedAt != null && !currentPasswordChangedAt.equals(passwordChangedAt))) {
                return CompletableFuture.completedFuture(false);
            }
            enabled = true; lastStep = step; backup = new ArrayList<>(hashes);
            return CompletableFuture.completedFuture(true);
        }
        public CompletableFuture<Boolean> useStep(Long id, byte[] expectedSecret, Instant passwordChangedAt, long step) {
            if (!enabled || !java.util.Arrays.equals(secret, expectedSecret) || step <= lastStep
                    || (currentPasswordChangedAt != null && !currentPasswordChangedAt.equals(passwordChangedAt))) {
                return CompletableFuture.completedFuture(false);
            }
            lastStep = step;
            return CompletableFuture.completedFuture(true);
        }
        public CompletableFuture<Boolean> consumeBackupCode(Long id, byte[] expectedSecret,
                                                            Instant passwordChangedAt, String hash) {
            if (!enabled || !java.util.Arrays.equals(secret, expectedSecret)
                    || (currentPasswordChangedAt != null && !currentPasswordChangedAt.equals(passwordChangedAt))) {
                return CompletableFuture.completedFuture(false);
            }
            return CompletableFuture.completedFuture(backup.remove(hash));
        }
        public CompletableFuture<Boolean> replaceBackupCodes(Long id, byte[] expectedSecret, Instant passwordChangedAt,
                                                             long step, List<String> hashes) {
            if (!enabled || !java.util.Arrays.equals(secret, expectedSecret) || step <= lastStep
                    || (currentPasswordChangedAt != null && !currentPasswordChangedAt.equals(passwordChangedAt))) {
                return CompletableFuture.completedFuture(false);
            }
            lastStep = step;
            backup = new ArrayList<>(hashes);
            return CompletableFuture.completedFuture(true);
        }
        public CompletableFuture<Boolean> disable(Long id, byte[] expectedSecret, Instant passwordChangedAt) {
            if (!enabled || !java.util.Arrays.equals(secret, expectedSecret)
                    || (currentPasswordChangedAt != null && !currentPasswordChangedAt.equals(passwordChangedAt))) {
                return CompletableFuture.completedFuture(false);
            }
            secret = null; enabled = false; backup = new ArrayList<>();
            return CompletableFuture.completedFuture(true);
        }
    }

    private final TotpService totp = new TotpService(new byte[32], new byte[32]);
    private final UUID uuid = UUID.randomUUID();
    private final byte[] ip = {1};
    private MemoryTotpRepository repository;
    private AccountRepository accounts;
    private Account account;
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
        account = Account.createNew(uuid, "Player", "player", "hash");
        repository.currentPasswordChangedAt = account.getPasswordChangedAt();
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
        doReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(io.github.touchfalls.authsecured.domain.auth.AuthResult.SUCCESS))).when(login).completeLogin(any(), any());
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

        assertEquals(TwoFactorService.Status.INVALID_CODE, service.verifyLogin(uuid, "123456", ip, account.getPasswordChangedAt()).join().status());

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

        assertEquals(TwoFactorService.Status.OK, service.verifyLogin(uuid, code, ip, account.getPasswordChangedAt()).join().status());
        verify(login).completeLogin(any(), eq(ip));

        assertEquals(TwoFactorService.Status.INVALID_CODE, service.verifyLogin(uuid, code, ip, account.getPasswordChangedAt()).join().status(),
                "the same code cannot be replayed");
    }

    @Test
    void aBackupCodeWorksOnceAndDisableNeedsACode() {
        List<String> backup = enable();

        assertEquals(TwoFactorService.Status.OK, service.verifyLogin(uuid, backup.get(0).toLowerCase(), ip, account.getPasswordChangedAt()).join().status());
        assertEquals(TwoFactorService.Status.INVALID_CODE, service.verifyLogin(uuid, backup.get(0), ip, account.getPasswordChangedAt()).join().status());

        assertEquals(TwoFactorService.Status.INVALID_CODE, service.disable(uuid, "000000", ip).join().status());
        assertTrue(service.isEnabled(uuid).join());
        assertEquals(TwoFactorService.Status.OK, service.disable(uuid, backup.get(1), ip).join().status());
        assertFalse(service.isEnabled(uuid).join());
        assertEquals(TwoFactorService.Status.NOT_ENABLED, service.verifyLogin(uuid, "123456", ip, account.getPasswordChangedAt()).join().status());
    }

    @Test
    void aSecondCodeIsRefusedWhileTheFirstIsStillBeingChecked() {
        enable();
        CompletableFuture<Boolean> slow = new CompletableFuture<>();
        when(limits.isIpRateLimited(any())).thenReturn(slow).thenReturn(CompletableFuture.completedFuture(false));

        CompletableFuture<TwoFactorService.Outcome> first = service.verifyLogin(uuid, "123456", ip, account.getPasswordChangedAt());
        assertEquals(TwoFactorService.Status.RATE_LIMITED, service.verifyLogin(uuid, "654321", ip, account.getPasswordChangedAt()).join().status());
        verify(accounts, never()).incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any());

        slow.complete(false);
        assertEquals(TwoFactorService.Status.INVALID_CODE, first.join().status());
        assertEquals(TwoFactorService.Status.INVALID_CODE, service.verifyLogin(uuid, "654321", ip, account.getPasswordChangedAt()).join().status(),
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
        TwoFactorService.Outcome backupLogin = service.verifyLogin(uuid, original.get(0), ip, account.getPasswordChangedAt()).join();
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
                service.verifyLogin(uuid, original.get(1), ip, account.getPasswordChangedAt()).join().status(),
                "old backup codes are invalidated");
        assertEquals(TwoFactorService.Status.OK,
                service.verifyLogin(uuid, regenerated.backupCodes().get(0), ip, account.getPasswordChangedAt()).join().status(),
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
        repository.currentPasswordChangedAt = withFailures.getPasswordChangedAt();
        when(accounts.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(Optional.of(withFailures)));

        TwoFactorService.Outcome outcome = service.verifyLogin(uuid, currentCode(), ip, withFailures.getPasswordChangedAt()).join();

        assertEquals(TwoFactorService.Status.OK, outcome.status());
        assertEquals(2, outcome.previousFailedAttempts());
    }

    @Test
    void limitsAndLocksStopTheCheckBeforeAnyCodeIsTried() {
        enable();
        when(limits.isAccountRateLimited("player")).thenReturn(CompletableFuture.completedFuture(true));

        assertEquals(TwoFactorService.Status.RATE_LIMITED, service.verifyLogin(uuid, currentCode(), ip, account.getPasswordChangedAt()).join().status());
        verify(login, never()).completeLogin(any(), any());
    }

    @Test
    void passwordChangedBetweenFactorsInvalidatesPendingChallenge() {
        var backup = enable().getFirst();
        var previous = account.getPasswordChangedAt();
        account.updatePassword("new-hash", previous.plusSeconds(1));
        repository.currentPasswordChangedAt = account.getPasswordChangedAt();
        assertEquals(TwoFactorService.Status.NO_PENDING, service.verifyLogin(uuid, backup, ip, previous).join().status());
        verify(login, never()).completeLogin(any(), any());
        assertEquals(8, repository.backup.size());
    }

    @Test
    void staleCredentialRevisionCannotMutateTwoFactorOrRecordFailure() {
        Instant originalRevision = account.getPasswordChangedAt();
        List<String> backup = enable();
        repository.lastStep = 0;
        String code = currentCode();

        // Password changes; operations carrying the older session revision must be rejected cleanly.
        account.updatePassword("new-hash", originalRevision.plusSeconds(5));
        repository.currentPasswordChangedAt = account.getPasswordChangedAt();

        assertEquals(TwoFactorService.Status.ERROR, service.beginSetup(uuid, originalRevision).join().status());
        assertEquals(TwoFactorService.Status.ERROR, service.confirmSetup(uuid, code, ip, originalRevision).join().status());
        assertEquals(TwoFactorService.Status.ERROR, service.regenerateBackupCodes(uuid, code, ip, originalRevision).join().status());
        assertEquals(TwoFactorService.Status.ERROR, service.disable(uuid, backup.getFirst(), ip, originalRevision).join().status());

        assertTrue(repository.enabled);
        assertEquals(8, repository.backup.size());
        verify(accounts, never()).incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any());
    }

    @Test
    void delayedBeginSetupCannotOverwriteNewerDraftOrRestoreAfterReset() {
        Instant initial = account.getPasswordChangedAt();
        var pendingFind = new CompletableFuture<Optional<TotpRepository.State>>();
        MemoryTotpRepository controlled = spy(repository);
        doReturn(pendingFind).doCallRealMethod().when(controlled).find(account.getId());
        TwoFactorService controlledService = new TwoFactorService(accounts, controlled, totp, limits,
                mock(SecurityService.class), login);

        var first = controlledService.beginSetup(uuid, initial);
        // Meanwhile a newer draft is saved on another server before the stale request proceeds.
        byte[] newerDraft = new byte[]{9, 9, 9};
        assertTrue(controlled.savePending(account.getId(), null, newerDraft, initial).join());
        pendingFind.complete(Optional.empty());

        assertEquals(TwoFactorService.Status.ERROR, first.join().status());
        assertArrayEquals(newerDraft, controlled.secret);

        // And after an admin temporary-password reset, setup is rejected outright.
        account.setTemporaryPassword("temp-hash", Instant.now().plusSeconds(600));
        repository.currentPasswordChangedAt = account.getPasswordChangedAt();
        repository.secret = null;
        assertEquals(TwoFactorService.Status.ERROR, service.beginSetup(uuid).join().status());
        assertNull(repository.secret);
    }

    @Test
    void casMissOnDisableOrVerifyLoginAfterCredentialResetDoesNotRecordFailure() {
        List<String> backup = enable();
        repository.lastStep = 0;
        String code = currentCode();
        Instant initial = account.getPasswordChangedAt();
        Account staleSnapshot = new Account(account.getId(), uuid, "Player", "player", "hash",
                io.github.touchfalls.authsecured.domain.account.AccountStatus.ACTIVE,
                0, null, initial, initial, null, initial);
        Account resetSnapshot = new Account(account.getId(), uuid, "Player", "player", "reset-hash",
                io.github.touchfalls.authsecured.domain.account.AccountStatus.ACTIVE,
                0, null, initial, initial, null, initial.plusSeconds(10));

        // Simulate admin reset landing between repository.find() and useStep()/consumeBackupCode().
        MemoryTotpRepository controlled = spy(repository);
        var pendingDisableFind = new CompletableFuture<Optional<TotpRepository.State>>();
        var pendingLoginFind = new CompletableFuture<Optional<TotpRepository.State>>();
        TotpRepository.State stateSnapshot = repository.find(account.getId()).join().orElseThrow();
        doReturn(pendingDisableFind).doCallRealMethod().when(controlled).find(account.getId());
        when(accounts.findByUuid(uuid)).thenReturn(
                CompletableFuture.completedFuture(Optional.of(staleSnapshot)),
                CompletableFuture.completedFuture(Optional.of(resetSnapshot)));
        TwoFactorService controlledService = new TwoFactorService(accounts, controlled, totp, limits,
                mock(SecurityService.class), login);

        var disabling = controlledService.disable(uuid, code, ip, initial);
        controlled.currentPasswordChangedAt = resetSnapshot.getPasswordChangedAt();
        pendingDisableFind.complete(Optional.of(stateSnapshot));
        assertEquals(TwoFactorService.Status.ERROR, disabling.join().status());
        verify(accounts, never()).incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any());
        verify(limits, never()).recordFailedLoginAttempt(anyString(), any());

        // Same race during verifyLogin using a backup code: CAS miss returns NO_PENDING without recording failure.
        Instant secondRevision = resetSnapshot.getPasswordChangedAt();
        Account resetSnapshot2 = new Account(account.getId(), uuid, "Player", "player", "reset-hash-2",
                io.github.touchfalls.authsecured.domain.account.AccountStatus.ACTIVE,
                0, null, initial, initial, null, secondRevision.plusSeconds(10));
        doReturn(pendingLoginFind).doCallRealMethod().when(controlled).find(account.getId());
        when(accounts.findByUuid(uuid)).thenReturn(
                CompletableFuture.completedFuture(Optional.of(resetSnapshot)),
                CompletableFuture.completedFuture(Optional.of(resetSnapshot2)));
        var verifying = controlledService.verifyLogin(uuid, backup.getFirst(), ip, secondRevision);
        controlled.currentPasswordChangedAt = resetSnapshot2.getPasswordChangedAt();
        pendingLoginFind.complete(Optional.of(stateSnapshot));
        assertEquals(TwoFactorService.Status.NO_PENDING, verifying.join().status());
        verify(accounts, never()).incrementFailedAttemptsAtomic(any(), anyInt(), anyLong(), anyLong(), any());
        verify(limits, never()).recordFailedLoginAttempt(anyString(), any());
    }
}
