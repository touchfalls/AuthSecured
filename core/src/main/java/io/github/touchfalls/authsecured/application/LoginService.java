package io.github.touchfalls.authsecured.application;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.SecurityNotifier;
import io.github.touchfalls.authsecured.ports.TotpRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.util.FailureDiagnostics;
import io.github.touchfalls.authsecured.util.UsernameNormalizer;

import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

public class LoginService {

    /**
     * Outcome of a password login, including how many failed login attempts were recorded
     * on the account before this successful authentication cleared them.
     */
    public record LoginOutcome(AuthResult result, int failedAttempts, Session session, Instant pendingPasswordChangedAt) {
        public LoginOutcome(AuthResult result, int failedAttempts, Session session) {
            this(result, failedAttempts, session, null);
        }

        public LoginOutcome(AuthResult result, int failedAttempts) {
            this(result, failedAttempts, null);
        }

        public static LoginOutcome of(AuthResult result) {
            return new LoginOutcome(result, 0);
        }
    }

    /**
     * Outcome of a password check. {@code account} is present only when the
     * supplied password was verified and the account may continue the flow:
     * {@link AuthResult#SUCCESS} or {@link AuthResult#PASSWORD_CHANGE_REQUIRED}.
     */
    public record CredentialCheck(AuthResult result, Account account, String usernameNormalized) {
        public boolean accepted() {
            return account != null
                    && (result == AuthResult.SUCCESS || result == AuthResult.PASSWORD_CHANGE_REQUIRED);
        }
    }

    private final AccountRepository accountRepository;
    private final PasswordService passwordService;
    private final RateLimitService rateLimitService;
    private final SessionService sessionService;
    private final SecurityService securityService;
    private final int maxFailedAttempts;
    private final long lockDurationSeconds;
    private final SecurityNotifier securityNotifier;
    private final PlatformLogger logger;
    private volatile TotpRepository totpRepository;
    private final Set<UUID> inFlight = ConcurrentHashMap.newKeySet();
    // Half of the Argon2 queue (PasswordService: 4 workers, 16 queued jobs each), so a flood of
    // connections from one address cannot crowd every other player's login out of it.
    static final int MAX_CHECKS_PER_ADDRESS = 32;
    private final Map<String, Integer> inFlightByAddress = new ConcurrentHashMap<>();

    public LoginService(AccountRepository accountRepository, PasswordService passwordService,
                        RateLimitService rateLimitService, SessionService sessionService,
                        SecurityService securityService, int maxFailedAttempts, long lockDurationSeconds) {
        this(accountRepository, passwordService, rateLimitService, sessionService, securityService,
                maxFailedAttempts, lockDurationSeconds, SecurityNotifier.NOOP, null);
    }

    public LoginService(AccountRepository accountRepository, PasswordService passwordService,
                        RateLimitService rateLimitService, SessionService sessionService,
                        SecurityService securityService, int maxFailedAttempts, long lockDurationSeconds,
                        SecurityNotifier securityNotifier) {
        this(accountRepository, passwordService, rateLimitService, sessionService, securityService,
                maxFailedAttempts, lockDurationSeconds, securityNotifier, null);
    }

    public LoginService(AccountRepository accountRepository, PasswordService passwordService,
                        RateLimitService rateLimitService, SessionService sessionService,
                        SecurityService securityService, int maxFailedAttempts, long lockDurationSeconds,
                        SecurityNotifier securityNotifier, PlatformLogger logger) {
        this.accountRepository = accountRepository;
        this.passwordService = passwordService;
        this.rateLimitService = rateLimitService;
        this.sessionService = sessionService;
        this.securityService = securityService;
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockDurationSeconds = lockDurationSeconds;
        this.securityNotifier = securityNotifier == null ? SecurityNotifier.NOOP : securityNotifier;
        this.logger = logger;
    }

    public CompletableFuture<AuthResult> login(UUID playerUuid, String username, char[] password, byte[] ipHash) {
        return loginWithDetails(playerUuid, username, password, ipHash).thenApply(LoginOutcome::result);
    }

    public CompletableFuture<LoginOutcome> loginWithDetails(UUID playerUuid, String username, char[] password, byte[] ipHash) {
        if (ipHash == null || ipHash.length == 0) {
            if (logger != null) {
                logger.severe("Login rejected because the client IP is unavailable. Check proxy forwarding.");
            }
            return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.INTERNAL_ERROR));
        }
        Object operationGeneration = sessionService.currentOperationGeneration(playerUuid);
        return verifyCredentials(playerUuid, username, password, ipHash)
                .thenCompose(check -> {
                    if (!check.accepted()) {
                        return CompletableFuture.completedFuture(LoginOutcome.of(check.result()));
                    }
                    Account account = check.account();
                    Instant now = Instant.now();
                    if (check.result() == AuthResult.PASSWORD_CHANGE_REQUIRED) {
                        return recordSuccessfulAuthentication(account, check.usernameNormalized(), now)
                                .thenCompose(v -> securityService.logLoginAttempt(account.getId(), ipHash, true,
                                        "TEMPORARY_PASSWORD_ACCEPTED"))
                                .thenApply(v -> LoginOutcome.of(AuthResult.PASSWORD_CHANGE_REQUIRED));
                    }
                    return hasTwoFactor(account).thenCompose(twoFactor -> {
                        upgradeHashIfOutdated(account, password);
                        if (twoFactor) {
                            // The password alone is not enough: no session and no reset of the failure
                            // counters until the code is accepted (TwoFactorService).
                            return securityService.logLoginAttempt(account.getId(), ipHash, false, "TWO_FACTOR_PENDING")
                                    .thenApply(v -> new LoginOutcome(AuthResult.TWO_FACTOR_REQUIRED, 0, null, account.getPasswordChangedAt()));
                        }
                        return operationGeneration == null
                                ? completeLogin(account, ipHash)
                                : completeLogin(account, ipHash, operationGeneration);
                    });
                }).exceptionally(ex -> {
                    if (logger != null) logger.severe("Login failed internally ("
                            + FailureDiagnostics.causeTypes(ex) + "). Sensitive details are hidden.");
                    return LoginOutcome.of(AuthResult.INTERNAL_ERROR);
                });
    }

    /**
     * Verifies a password with every brute-force protection that applies to
     * {@code /login}: IP and account rate limits, the persistent failed-attempt
     * counter, account locks and temporary-password expiry. Failures are audited
     * and reported to the security notifier. Callers must not treat the password
     * as proven unless {@link CredentialCheck#accepted()} is true.
     *
     * <p>A locked account always yields {@link AuthResult#ACCOUNT_LOCKED}, for
     * correct and wrong passwords alike, after the same Argon2 work, so the lock
     * cannot be used as an oracle that confirms a guessed password.</p>
     *
     * @param username player name used for account rate limits; when blank the
     *                 stored account name is used
     */
    public CompletableFuture<CredentialCheck> verifyCredentials(UUID playerUuid, String username,
                                                                char[] password, byte[] ipHash) {
        if (playerUuid == null) {
            return checkCredentials(null, username, password, ipHash);
        }
        return withPasswordLimit(playerUuid, ipHash,
                rejected(AuthResult.RATE_LIMITED, UsernameNormalizer.normalize(username)),
                () -> checkCredentials(playerUuid, username, password, ipHash));
    }

    /** Logins and registrations compete for the same Argon2 workers. */
    <T> CompletableFuture<T> withPasswordLimit(UUID playerUuid, byte[] ipHash, T limited,
                                               java.util.function.Supplier<CompletableFuture<T>> work) {
        if (!inFlight.add(playerUuid)) return CompletableFuture.completedFuture(limited);
        String address = ipHash == null ? "" : HexFormat.of().formatHex(ipHash);
        if (inFlightByAddress.merge(address, 1, Integer::sum) > MAX_CHECKS_PER_ADDRESS) {
            release(playerUuid, address);
            return CompletableFuture.completedFuture(limited);
        }
        try {
            return work.get().whenComplete((result, error) -> release(playerUuid, address));
        } catch (RuntimeException exception) {
            release(playerUuid, address);
            throw exception;
        }
    }

    private void release(UUID playerUuid, String address) {
        inFlight.remove(playerUuid);
        inFlightByAddress.computeIfPresent(address, (key, count) -> count > 1 ? count - 1 : null);
    }

    private CompletableFuture<CredentialCheck> checkCredentials(UUID playerUuid, String username,
                                                                char[] password, byte[] ipHash) {
        if (playerUuid == null || password == null || ipHash == null || ipHash.length == 0) {
            return CompletableFuture.completedFuture(new CredentialCheck(AuthResult.INTERNAL_ERROR, null, ""));
        }
        String requestedName = UsernameNormalizer.normalize(username);
        String alertName = username == null || username.isBlank() ? requestedName : username;

        return rateLimitService.isIpRateLimited(ipHash).thenCompose(ipLimited -> {
            if (ipLimited) {
                // Not alerted: this is a consequence of an already-reported attack, not a
                // new event, and distinct fake names could otherwise flood the alert cooldown.
                return securityService.logLoginAttempt(null, ipHash, false, "IP_RATE_LIMITED")
                        .thenApply(ignored -> rejected(AuthResult.RATE_LIMITED, requestedName));
            }
            return accountRepository.findByUuid(playerUuid).thenCompose(optAccount -> {
                Account account = optAccount.orElse(null);
                // The account limit is keyed by the stored account, never by the typed name: in offline
                // mode "sTeve" has its own UUID and no account, and must not lock the real "Steve".
                // Without an account only the IP limit applies.
                String normalized = account != null ? account.getUsernameNormalized() : "";
                return rateLimitService.isAccountRateLimited(normalized).thenCompose(accountLimited -> {
                    if (accountLimited) {
                        return securityService.logLoginAttempt(account == null ? null : account.getId(),
                                        ipHash, false, "ACCOUNT_RATE_LIMITED")
                                .thenApply(ignored -> rejected(AuthResult.RATE_LIMITED, normalized));
                    }
                    if (account == null) {
                        // Timing protection: verify a dummy hash when the account does not exist.
                        return passwordService.verifyDummyAsync(password)
                                .thenCompose(ignored -> rateLimitService.recordFailedLoginAttempt(normalized, ipHash))
                                .thenCompose(ignored -> securityService.logLoginAttempt(
                                        null, ipHash, false, "INVALID_CREDENTIALS"))
                                .thenApply(ignored -> rejected(AuthResult.INVALID_PASSWORD, normalized));
                    }
                    return passwordService.verifyPasswordAsync(password, account.getPasswordHash())
                            .thenCompose(valid -> evaluate(account, valid, normalized, alertName, ipHash));
                });
            });
        });
    }

    /** Enables the authenticator check in {@link #login}; without it passwords alone log in. */
    public void enableTwoFactor(TotpRepository totpRepository) {
        this.totpRepository = totpRepository;
    }

    // A failed lookup fails the login: with an authenticator set up, guessing wrong must never mean "allow".
    private CompletableFuture<Boolean> hasTwoFactor(Account account) {
        TotpRepository repository = totpRepository;
        if (repository == null) return CompletableFuture.completedFuture(false);
        return repository.find(account.getId())
                .thenApply(state -> state.map(TotpRepository.State::enabled).orElse(false));
    }

    /**
     * Everything that follows a proven login: clears the failure counters, opens the session, audits and
     * checks the address.
     */
    public CompletableFuture<LoginOutcome> completeLogin(Account account, byte[] ipHash) {
        return completeLogin(account, ipHash, null);
    }

    CompletableFuture<LoginOutcome> completeLogin(Account account, byte[] ipHash, Object operationGeneration) {
        if (operationGeneration != null && !sessionService.isOperationCurrent(account.getUuid(), operationGeneration)) {
            return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.NO_SESSION));
        }
        return recordSuccessfulAuthentication(account, account.getUsernameNormalized(), Instant.now())
                .thenCompose(v -> startSession(account, ipHash, operationGeneration))
                .thenCompose(outcome -> {
                    if (outcome.result() == AuthResult.NO_SESSION) {
                        return CompletableFuture.completedFuture(outcome);
                    }
                    return securityService.logLoginAttempt(account.getId(), ipHash, true, "SUCCESS")
                            .thenCompose(v -> securityService.logSecurityEvent(
                                    account.getId(), SecurityEventType.LOGIN_SUCCESS, ipHash, "{}"))
                            .thenApply(v -> outcome);
                });
    }

    CompletableFuture<LoginOutcome> startSession(Account account, byte[] ipHash) {
        return startSession(account, ipHash, null);
    }

    CompletableFuture<LoginOutcome> startSession(Account account, byte[] ipHash, Object operationGeneration) {
        CompletableFuture<Session> created = operationGeneration == null
                ? sessionService.createSession(account.getId(), account.getUuid(), ipHash, "default-server",
                        account.getPasswordChangedAt())
                : sessionService.createSession(account.getId(), account.getUuid(), ipHash, "default-server",
                        account.getPasswordChangedAt(), operationGeneration);
        return created.thenCompose(session -> {
            if (session == null) {
                return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.NO_SESSION));
            }
            return notePreviousAddress(account.getId(), account.getUsername(), ipHash)
                    .thenApply(changed -> new LoginOutcome(changed ? AuthResult.SUCCESS_NEW_ADDRESS : AuthResult.SUCCESS,
                            Math.max(0, account.getFailedLoginAttempts()), session));
        });
    }

    Object currentOperationGeneration(UUID playerUuid) {
        return sessionService.currentOperationGeneration(playerUuid);
    }

    /**
     * Records this login's address and reports whether it differs from the previous one. A failure
     * here only loses the notice; it must not fail a login that already succeeded.
     */
    CompletableFuture<Boolean> notePreviousAddress(Long accountId, String username, byte[] ipHash) {
        if (ipHash == null || ipHash.length == 0) return CompletableFuture.completedFuture(false);
        return accountRepository.exchangeLastLoginIpHash(accountId, ipHash)
                .thenCompose(previous -> {
                    if (previous.isEmpty() || MessageDigest.isEqual(previous.get(), ipHash)) {
                        return CompletableFuture.completedFuture(false);
                    }
                    securityNotifier.newAddress(username);
                    return securityService.logSecurityEvent(
                            accountId, SecurityEventType.LOGIN_NEW_ADDRESS, ipHash, "{}")
                            .thenApply(v -> true);
                })
                .exceptionally(error -> {
                    if (logger != null) logger.warning("Could not record the login address. Details are hidden.");
                    return false;
                });
    }

    CompletableFuture<Void> recordFailure(Account account, byte[] ipHash, String reason) {
        securityNotifier.loginFailure(account.getUsername(), reason);
        return accountRepository.incrementFailedAttemptsAtomic(account.getId(), maxFailedAttempts,
                        lockDurationSeconds, rateLimitService.getAccountWindowSeconds(), Instant.now())
                .thenCompose(count -> rateLimitService.recordFailedLoginAttempt(account.getUsernameNormalized(), ipHash)
                        .thenCompose(v -> securityService.logLoginAttempt(account.getId(), ipHash, false, reason))
                        .thenCompose(v -> count >= maxFailedAttempts
                                ? securityService.logSecurityEvent(account.getId(), SecurityEventType.ACCOUNT_LOCKED, ipHash, "{}")
                                : CompletableFuture.completedFuture(null)));
    }

    private CompletableFuture<CredentialCheck> evaluate(Account account, boolean valid, String normalized,
                                                        String alertName, byte[] ipHash) {
        Instant now = Instant.now();
        if (account.isLocked(now)) {
            // Identical handling for correct and wrong passwords: the response
            // must not reveal whether a guess was right while the lock is active.
            securityNotifier.loginFailure(alertName, "ACCOUNT_LOCKED");
            return rateLimitService.recordFailedLoginAttempt(normalized, ipHash)
                    .thenCompose(v -> securityService.logLoginAttempt(account.getId(), ipHash, false, "ACCOUNT_LOCKED"))
                    .thenApply(v -> rejected(AuthResult.ACCOUNT_LOCKED, normalized));
        }
        if (!valid) {
            return recordFailure(account, ipHash, "INVALID_PASSWORD")
                    .thenApply(v -> rejected(AuthResult.INVALID_PASSWORD, normalized));
        }
        if (account.isTemporaryPasswordExpired(now)) {
            return securityService.logLoginAttempt(account.getId(), ipHash, false, "TEMPORARY_PASSWORD_EXPIRED")
                    .thenCompose(v -> securityService.logSecurityEvent(
                            account.getId(), SecurityEventType.TEMPORARY_PASSWORD_EXPIRED, ipHash, "{}"))
                    .thenApply(v -> rejected(AuthResult.TEMPORARY_PASSWORD_EXPIRED, normalized));
        }
        AuthResult result = account.isPasswordChangeRequired()
                ? AuthResult.PASSWORD_CHANGE_REQUIRED : AuthResult.SUCCESS;
        return CompletableFuture.completedFuture(new CredentialCheck(result, account, normalized));
    }

    /** Clears the persistent failed-attempt counter and the rate-limit state after a proven password. */
    public CompletableFuture<Void> recordSuccessfulAuthentication(Account account, String usernameNormalized,
                                                                  Instant now) {
        String normalized = usernameNormalized == null || usernameNormalized.isBlank()
                ? account.getUsernameNormalized() : usernameNormalized;
        return accountRepository.resetFailedAttemptsAtomic(account.getId(), account.getPasswordChangedAt(), now)
                .thenCompose(updated -> updated
                        ? rateLimitService.recordSuccessfulLogin(normalized)
                        : CompletableFuture.failedFuture(new IllegalStateException("Account changed")));
    }

    /**
     * Clears the account's rate-limit lock and failed-attempt counter without touching the
     * password. Used after an administrator unlocks an account or issues a temporary password,
     * so the player is not immediately rate-limited again by the attempts that led to the lock.
     */
    public CompletableFuture<Void> clearRateLimit(String usernameNormalized) {
        return rateLimitService.recordSuccessfulLogin(usernameNormalized);
    }

    /**
     * Re-hashes a just-proven password whose stored hash predates the current Argon2 settings,
     * so raising the cost in config.yml reaches existing accounts as their owners log in.
     * Runs in the background and never changes the login result.
     */
    private void upgradeHashIfOutdated(Account account, char[] password) {
        String storedHash = account.getPasswordHash();
        if (!passwordService.needsRehash(storedHash)) {
            return;
        }
        char[] copy = password.clone();
        passwordService.hashPasswordAsync(copy)
                .thenCompose(newHash -> accountRepository.replacePasswordHash(
                        account.getId(), storedHash, newHash, Instant.now()))
                .whenComplete((replaced, error) -> {
                    Arrays.fill(copy, '\0');
                    if (error != null && logger != null) {
                        logger.warning("Password hash upgrade failed (" + FailureDiagnostics.causeTypes(error)
                                + "); the existing hash stays valid.");
                    }
                });
    }

    private static CredentialCheck rejected(AuthResult result, String normalized) {
        return new CredentialCheck(result, null, normalized);
    }
}
