package io.github.touchfalls.authsecured.application;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.infrastructure.security.TotpService;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.TotpRepository;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Authenticator (TOTP) setup and the second step of login. Every wrong code counts against the same
 * failure counters, locks and rate limits as a wrong password, because a 6-digit code is easy to guess.
 */
public class TwoFactorService {

    public static final int LOW_BACKUP_CODES_THRESHOLD = 2;

    public enum Status {
        OK, ALREADY_ENABLED, NOT_ENABLED, NO_PENDING, INVALID_CODE, RATE_LIMITED, ACCOUNT_LOCKED, ERROR
    }

    public record StatusInfo(boolean enabled, int backupCodesRemaining) { }

    /**
     * {@code uri} and {@code secret} are set after a setup starts, {@code backupCodes} once it is confirmed
     * or regenerated, {@code remainingBackupCodes} is non-negative when a backup code was consumed during login,
     * and {@code previousFailedAttempts} holds failures recorded before this login cleared them.
     */
    public record Outcome(Status status, boolean newAddress, String uri, String secret,
                          List<String> backupCodes, int remainingBackupCodes, int previousFailedAttempts) {
        public Outcome(Status status, boolean newAddress, String uri, String secret, List<String> backupCodes) {
            this(status, newAddress, uri, secret, backupCodes, -1, 0);
        }

        public Outcome(Status status, boolean newAddress, String uri, String secret,
                       List<String> backupCodes, int remainingBackupCodes) {
            this(status, newAddress, uri, secret, backupCodes, remainingBackupCodes, 0);
        }

        static Outcome of(Status status) {
            return new Outcome(status, false, null, null, List.of(), -1, 0);
        }
    }

    private static final String ISSUER = "AuthSecured";

    private final AccountRepository accountRepository;
    private final TotpRepository totpRepository;
    private final TotpService totpService;
    private final RateLimitService rateLimitService;
    private final SecurityService securityService;
    private final LoginService loginService;
    private final Set<UUID> inFlight = ConcurrentHashMap.newKeySet();

    public TwoFactorService(AccountRepository accountRepository, TotpRepository totpRepository,
                            TotpService totpService, RateLimitService rateLimitService,
                            SecurityService securityService, LoginService loginService) {
        this.accountRepository = accountRepository;
        this.totpRepository = totpRepository;
        this.totpService = totpService;
        this.rateLimitService = rateLimitService;
        this.securityService = securityService;
        this.loginService = loginService;
    }

    public CompletableFuture<Boolean> isEnabled(UUID playerUuid) {
        return getStatus(playerUuid).thenApply(StatusInfo::enabled);
    }

    public CompletableFuture<StatusInfo> getStatus(UUID playerUuid) {
        return accountRepository.findByUuid(playerUuid).thenCompose(account -> account.isEmpty()
                ? CompletableFuture.completedFuture(new StatusInfo(false, 0))
                : getStatusByAccountId(account.get().getId()));
    }

    public CompletableFuture<StatusInfo> getStatusByAccountId(Long accountId) {
        return totpRepository.find(accountId).thenApply(opt -> opt
                .filter(TotpRepository.State::enabled)
                .map(state -> new StatusInfo(true, state.backupCodeHashes().size()))
                .orElseGet(() -> new StatusInfo(false, 0)));
    }

    /** Starts a setup: a new secret is stored but stays off until {@link #confirmSetup} sees a valid code. */
    public CompletableFuture<Outcome> beginSetup(UUID playerUuid) {
        return exclusive(playerUuid, () -> accountRepository.findByUuid(playerUuid).thenCompose(optional -> {
            if (optional.isEmpty()) return done(Status.ERROR);
            Account account = optional.get();
            return totpRepository.find(account.getId()).thenCompose(state -> {
                if (state.isPresent() && state.get().enabled()) return done(Status.ALREADY_ENABLED);
                byte[] secret = totpService.newSecret();
                String uri = totpService.otpauthUri(ISSUER, account.getUsername(), secret);
                String base32 = TotpService.toBase32(secret);
                byte[] encrypted = totpService.encrypt(secret);
                Arrays.fill(secret, (byte) 0);
                return totpRepository.savePending(account.getId(), encrypted)
                        .thenApply(saved -> saved ? new Outcome(Status.OK, false, uri, base32, List.of())
                                : Outcome.of(Status.ALREADY_ENABLED));
            });
        }));
    }

    public CompletableFuture<Outcome> confirmSetup(UUID playerUuid, String code, byte[] ipHash) {
        return withAccount(playerUuid, ipHash, (account, state) -> {
            if (state == null) return done(Status.NO_PENDING);
            if (state.enabled()) return done(Status.ALREADY_ENABLED);
            long step = matchingTotpStep(state.encryptedSecret(), code, 0);
            if (step < 0) return recordFailure(account, ipHash);
            List<String> codes = totpService.newBackupCodes();
            List<String> hashes = codes.stream().map(totpService::hashBackupCode).toList();
            return totpRepository.enable(account.getId(), state.encryptedSecret(), step, hashes).thenCompose(enabled -> {
                if (!enabled) return done(Status.NO_PENDING);
                return securityService.logSecurityEvent(account.getId(), SecurityEventType.TWO_FACTOR_ENABLED, ipHash, "{}")
                        .thenApply(v -> new Outcome(Status.OK, false, null, null, codes));
            });
        });
    }

    /** Replaces all backup codes after confirming with a current code from the authenticator app (not a backup code). */
    public CompletableFuture<Outcome> regenerateBackupCodes(UUID playerUuid, String code, byte[] ipHash) {
        return withAccount(playerUuid, ipHash, (account, state) -> {
            if (state == null || !state.enabled()) return done(Status.NOT_ENABLED);
            long step = matchingTotpStep(state.encryptedSecret(), code, state.lastStep());
            if (step < 0) return recordFailure(account, ipHash);
            List<String> codes = totpService.newBackupCodes();
            List<String> hashes = codes.stream().map(totpService::hashBackupCode).toList();
            return totpRepository.replaceBackupCodes(account.getId(), state.encryptedSecret(), step, hashes).thenCompose(replaced -> {
                if (!replaced) return recordFailure(account, ipHash);
                return securityService.logSecurityEvent(
                                account.getId(), SecurityEventType.TWO_FACTOR_BACKUP_CODES_REGENERATED, ipHash, "{}")
                        .thenApply(v -> new Outcome(Status.OK, false, null, null, codes, codes.size()));
            });
        });
    }

    /** Turns the authenticator off; a current code or a backup code is required. */
    public CompletableFuture<Outcome> disable(UUID playerUuid, String code, byte[] ipHash) {
        return withAccount(playerUuid, ipHash, (account, state) -> {
            if (state == null || !state.enabled()) return done(Status.NOT_ENABLED);
            return checkCode(account, state, code).thenCompose(check -> {
                if (!check.valid()) return recordFailure(account, ipHash);
                return totpRepository.disable(account.getId())
                        .thenCompose(changed -> changed ? securityService.logSecurityEvent(
                                account.getId(), SecurityEventType.TWO_FACTOR_DISABLED, ipHash, "{}")
                                .thenApply(v -> Outcome.of(Status.OK)) : done(Status.NOT_ENABLED));
            });
        });
    }

    /**
     * Account recovery: an administrator issued a temporary password, which can be used without a code, so the
     * authenticator is switched off along with the old password. The player can set it up again afterwards.
     */
    public CompletableFuture<Void> resetForRecovery(Long accountId) {
        return totpRepository.disable(accountId).thenCompose(changed -> changed ? securityService.logSecurityEvent(
                accountId, SecurityEventType.TWO_FACTOR_DISABLED, null, "{\"reason\":\"administrator_reset\"}")
                : CompletableFuture.completedFuture(null));
    }

    /** The second step of login: on a valid code the login completes exactly as after a password. */
    public CompletableFuture<Outcome> verifyLogin(UUID playerUuid, String code, byte[] ipHash) {
        return withAccount(playerUuid, ipHash, (account, state) -> {
            if (state == null || !state.enabled()) return done(Status.NOT_ENABLED);
            return checkCode(account, state, code).thenCompose(check -> {
                if (!check.valid()) return recordFailure(account, ipHash);
                int remaining = check.usedBackupCode() ? Math.max(0, state.backupCodeHashes().size() - 1) : -1;
                int previousFailures = Math.max(0, account.getFailedLoginAttempts());
                return loginService.completeLogin(account, ipHash)
                        .thenApply(newAddress -> new Outcome(
                                Status.OK, newAddress, null, null, List.of(), remaining, previousFailures));
            });
        });
    }

    /** Runs {@code action} after the same IP, account and lock checks a password attempt goes through. */
    private CompletableFuture<Outcome> withAccount(UUID playerUuid, byte[] ipHash, Action action) {
        if (ipHash == null || ipHash.length == 0) return done(Status.ERROR);
        // One check per player at a time, as for passwords: the lock is read before the code is
        // compared and written after it, so parallel guesses would all pass a stale "not locked".
        return exclusive(playerUuid, () -> checkedAccount(playerUuid, ipHash, action));
    }

    private CompletableFuture<Outcome> exclusive(UUID playerUuid, java.util.function.Supplier<CompletableFuture<Outcome>> work) {
        if (!inFlight.add(playerUuid)) return done(Status.RATE_LIMITED);
        CompletableFuture<Outcome> result;
        try {
            result = work.get();
        } catch (RuntimeException exception) {
            result = CompletableFuture.failedFuture(exception);
        }
        return result.whenComplete((outcome, error) -> inFlight.remove(playerUuid));
    }

    private CompletableFuture<Outcome> checkedAccount(UUID playerUuid, byte[] ipHash, Action action) {
        return rateLimitService.isIpRateLimited(ipHash).thenCompose(ipLimited -> {
            if (ipLimited) return done(Status.RATE_LIMITED);
            return accountRepository.findByUuid(playerUuid).thenCompose(optional -> {
                if (optional.isEmpty()) return done(Status.ERROR);
                Account account = optional.get();
                return rateLimitService.isAccountRateLimited(account.getUsernameNormalized()).thenCompose(limited -> {
                    if (limited) return done(Status.RATE_LIMITED);
                    if (account.isLocked(Instant.now())) return done(Status.ACCOUNT_LOCKED);
                    return totpRepository.find(account.getId())
                            .thenCompose(state -> action.run(account, state.orElse(null)));
                });
            });
        });
    }

    private record CodeCheck(boolean valid, boolean usedBackupCode) { }

    private long matchingTotpStep(byte[] encryptedSecret, String code, long lastStep) {
        byte[] secret = totpService.decrypt(encryptedSecret);
        try {
            return totpService.matchingStep(secret, code, System.currentTimeMillis(), lastStep);
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /** A current code, or an unused backup code. Both work once. */
    private CompletableFuture<CodeCheck> checkCode(Account account, TotpRepository.State state, String code) {
        long step = matchingTotpStep(state.encryptedSecret(), code, state.lastStep());
        if (step >= 0) {
            return totpRepository.useStep(account.getId(), state.encryptedSecret(), step)
                    .thenApply(valid -> new CodeCheck(valid, false));
        }
        if (code == null || code.isBlank()) return CompletableFuture.completedFuture(new CodeCheck(false, false));
        return totpRepository.consumeBackupCode(account.getId(), totpService.hashBackupCode(code))
                .thenApply(valid -> new CodeCheck(valid, valid));
    }

    private CompletableFuture<Outcome> recordFailure(Account account, byte[] ipHash) {
        return loginService.recordFailure(account, ipHash, "INVALID_TWO_FACTOR_CODE")
                .thenApply(v -> Outcome.of(Status.INVALID_CODE));
    }

    private static CompletableFuture<Outcome> done(Status status) {
        return CompletableFuture.completedFuture(Outcome.of(status));
    }

    private interface Action {
        CompletableFuture<Outcome> run(Account account, TotpRepository.State state);
    }
}
