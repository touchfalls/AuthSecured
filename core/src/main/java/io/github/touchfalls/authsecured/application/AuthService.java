package io.github.touchfalls.authsecured.application;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.account.AccountStatus;
import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.application.LoginService.LoginOutcome;
import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.infrastructure.security.SecureRandomProvider;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.util.FailureDiagnostics;
import io.github.touchfalls.authsecured.util.UsernameNormalizer;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.time.Instant;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

public class AuthService {

    private record LocalResetState(Instant passwordChangedAt, Instant retainUntil) { }

    private final RegistrationService registrationService;
    private final LoginService loginService;
    private final PasswordService passwordService;
    private final SessionService sessionService;
    private final SecurityService securityService;
    private final AccountRepository accountRepository;
    private final PlatformLogger logger;
    private final Map<Long, LocalResetState> localResetStates = new ConcurrentHashMap<>();

    public AuthService(RegistrationService registrationService, LoginService loginService,
                       PasswordService passwordService, SessionService sessionService,
                       SecurityService securityService, AccountRepository accountRepository) {
        this(registrationService, loginService, passwordService, sessionService,
                securityService, accountRepository, null);
    }

    public AuthService(RegistrationService registrationService, LoginService loginService,
                       PasswordService passwordService, SessionService sessionService,
                       SecurityService securityService, AccountRepository accountRepository,
                       PlatformLogger logger) {
        this.registrationService = registrationService;
        this.loginService = loginService;
        this.passwordService = passwordService;
        this.sessionService = sessionService;
        this.securityService = securityService;
        this.accountRepository = accountRepository;
        this.logger = logger;
    }

    public CompletableFuture<AuthResult> register(UUID playerUuid, String username, char[] password, byte[] ipHash) {
        return registrationService.register(playerUuid, username, password, ipHash);
    }

    public CompletableFuture<LoginOutcome> registerWithDetails(UUID uuid, String username, char[] password, byte[] ipHash) {
        return registrationService.registerWithDetails(uuid, username, password, ipHash);
    }

    public CompletableFuture<AuthResult> login(UUID playerUuid, String username, char[] password, byte[] ipHash) {
        return loginService.login(playerUuid, username, password, ipHash);
    }

    public CompletableFuture<LoginService.LoginOutcome> loginWithDetails(UUID playerUuid, String username,
                                                                         char[] password, byte[] ipHash) {
        return loginService.loginWithDetails(playerUuid, username, password, ipHash);
    }

    public CompletableFuture<AuthResult> restoreSession(UUID playerUuid, String username, byte[] ipHash) {
        return restoreWithDetails(playerUuid, username, ipHash).thenApply(LoginOutcome::result);
    }

    public CompletableFuture<LoginOutcome> restoreWithDetails(UUID playerUuid, String username, byte[] ipHash) {
        return sessionService.findValidSession(playerUuid, ipHash).thenCompose(found -> {
            if (found.isEmpty()) return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.NO_SESSION));
            Session session = found.get();
            if (sessionService.isPersistent()) {
                return sessionService.observeSavedSessions(session).thenCompose(observed -> restored(observed, username, ipHash));
            }
            return accountRepository.findByUuid(playerUuid).thenCompose(current -> {
                Account account = current.orElse(null);
                if (account == null || !account.getId().equals(session.getAccountId()) || account.isPasswordChangeRequired()
                        || !account.getPasswordChangedAt().equals(session.getPasswordChangedAt())
                        || account.getStatus() == AccountStatus.SUSPENDED
                        || (account.getStatus() == AccountStatus.LOCKED
                            && account.getLockedUntil() == null)) {
                    sessionService.discardSavedSession(session);
                    return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.NO_SESSION));
                }
                return restored(session.withCredentials(account.getPasswordChangedAt(), account.getFailedLoginAttempts()), username, ipHash);
            });
        });
    }

    private CompletableFuture<LoginOutcome> restored(Session session, String username, byte[] ipHash) {
        return sessionService.confirmRestore(session).thenCompose(valid -> Boolean.TRUE.equals(valid)
                ? loginService.notePreviousAddress(session.getAccountId(), username, ipHash)
                        .thenApply(changed -> new LoginOutcome(changed ? AuthResult.SUCCESS_NEW_ADDRESS : AuthResult.SUCCESS,
                                session.getFailedAttempts(), session))
                : CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.NO_SESSION)));
    }

    public CompletableFuture<Void> revokeSavedSessions(UUID playerUuid) {
        return sessionService.revokeActiveSessionForPlayer(playerUuid)
                .thenCompose(id -> id.map(accountId -> auditAfterCommit(securityService.logSecurityEvent(
                                accountId, SecurityEventType.SESSION_REVOKED, null, "{}")))
                        .orElseGet(() -> CompletableFuture.completedFuture(null)));
    }

    private volatile TwoFactorService twoFactorService;

    public void setTwoFactorService(TwoFactorService twoFactorService) {
        this.twoFactorService = twoFactorService;
    }

    /** Null when two-factor authentication is not available on this server. */
    public TwoFactorService getTwoFactorService() {
        return twoFactorService;
    }

    private CompletableFuture<Void> clearAfterCommit(String normalized) {
        return loginService.clearRateLimit(normalized).exceptionally(error -> {
            if (logger != null) logger.warning("Account updated, but rate limits could not be cleared ("
                    + FailureDiagnostics.causeTypes(error) + ").");
            return null;
        });
    }

    private CompletableFuture<Void> auditAfterCommit(CompletableFuture<Void> auditFuture) {
        return auditFuture.exceptionally(error -> {
            if (logger != null) logger.warning("Change committed, but the audit event could not be recorded ("
                    + FailureDiagnostics.causeTypes(error) + ").");
            return null;
        });
    }

    public int getPasswordMinLength() {
        return passwordService.getMinLength();
    }

    /**
     * Changes the password after the old one passes the same checks as {@code /login}:
     * rate limits, failed-attempt counter, account lock and temporary-password expiry.
     */
    public CompletableFuture<AuthResult> changePassword(UUID playerUuid, String username, char[] oldPassword,
                                                        char[] newPassword, byte[] ipHash) {
        return changePasswordWithDetails(playerUuid, username, oldPassword, newPassword, ipHash).thenApply(LoginOutcome::result);
    }

    public CompletableFuture<LoginOutcome> changePasswordWithDetails(UUID playerUuid, String username, char[] oldPassword,
                                                                     char[] newPassword, byte[] ipHash) {
        if (!passwordService.validatePolicy(newPassword) || PasswordService.matchesUsername(newPassword, username)) {
            return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.VALIDATION_FAILED));
        }
        if (ipHash == null || ipHash.length == 0) {
            if (logger != null) {
                logger.severe("Password change rejected because the client IP is unavailable. Check proxy forwarding.");
            }
            return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.INTERNAL_ERROR));
        }

        Object operationGeneration = sessionService.currentOperationGeneration(playerUuid);
        return loginService.verifyCredentials(playerUuid, username, oldPassword, ipHash)
                .thenCompose(check -> {
                    if (!check.accepted()) {
                        return CompletableFuture.completedFuture(LoginOutcome.of(check.result()));
                    }
                    Account account = check.account();
                    if (constantTimeEquals(oldPassword, newPassword)) {
                        return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.PASSWORD_UNCHANGED));
                    }
                    return passwordService.hashPasswordAsync(newPassword)
                            .thenCompose(hash -> commitPassword(account, hash, ipHash, operationGeneration));
                }).exceptionally(ex -> {
                    if (logger != null) logger.severe("Password change failed internally ("
                            + FailureDiagnostics.causeTypes(ex) + "). Sensitive details are hidden.");
                    return LoginOutcome.of(AuthResult.INTERNAL_ERROR);
                });
    }

    private CompletableFuture<LoginOutcome> commitPassword(Account account, String hash, byte[] ipHash,
                                                           Object operationGeneration) {
        Instant now = credentialTime(account);
        boolean temporary = account.isPasswordChangeRequired();
        return accountRepository.updatePasswordHash(account.getId(), account.getPasswordHash(), hash, now, null)
                .thenCompose(update -> {
                    if (!update.updated()) return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.INVALID_PASSWORD));
                    invalidateLocalReset(account.getId(), now);
                    sessionService.forgetSaved(account);
                    sessionService.passwordChanged(account.getUuid(), account.getId(), account.getPasswordChangedAt(), now);
                    account.updatePassword(hash, now);
                    return clearAfterCommit(account.getUsernameNormalized())
                            .thenCompose(v -> securityService.logSecurityEvent(account.getId(),
                                    SecurityEventType.PASSWORD_CHANGE, ipHash, "{}"))
                            .thenCompose(v -> {
                                if (temporary) {
                                    CompletableFuture<LoginOutcome> started = operationGeneration == null
                                            ? loginService.startSession(account, ipHash)
                                            : loginService.startSession(account, ipHash, operationGeneration);
                                    return started
                                            .thenApply(outcome -> outcome.result() == AuthResult.NO_SESSION
                                                    ? LoginOutcome.of(AuthResult.PASSWORD_CHANGED_LOGIN_REQUIRED)
                                                    : new LoginOutcome(AuthResult.SUCCESS, 0, outcome.session()))
                                            .exceptionally(error -> LoginOutcome.of(AuthResult.PASSWORD_CHANGED_LOGIN_REQUIRED));
                                }
                                return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.SUCCESS));
                            });
                });
    }

    private static Instant credentialTime(Account account) {
        // PostgreSQL stores microseconds. Never reuse the previous credential timestamp.
        Instant now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MICROS);
        return now.isAfter(account.getPasswordChangedAt()) ? now : account.getPasswordChangedAt().plusNanos(1_000);
    }

    /** @param actor the administrator's UUID, or null for the console */
    public CompletableFuture<TemporaryPasswordReset> issueTemporaryPassword(String username,
                                                                              int passwordLength,
                                                                              long expirySeconds,
                                                                              UUID actor) {
        return issueTemporaryPassword(username, passwordLength, expirySeconds, actor, uuid -> { });
    }

    public CompletableFuture<TemporaryPasswordReset> issueTemporaryPassword(String username, int passwordLength,
                                                                              long expirySeconds, UUID actor,
                                                                              Consumer<UUID> onCommitted) {
        if (expirySeconds < 60 || expirySeconds > 86_400) {
            return CompletableFuture.failedFuture(new IllegalArgumentException(
                    "Temporary password expiry must be between 60 and 86400 seconds"));
        }
        String normalized = UsernameNormalizer.normalize(username);
        char[] temporaryPassword = SecureRandomProvider.generateTemporaryPassword(passwordLength);
        Instant expiresAt = Instant.now().plusSeconds(expirySeconds);
        return accountRepository.findByUsernameNormalized(normalized)
                .thenCompose(optAccount -> {
                    if (optAccount.isEmpty()) {
                        Arrays.fill(temporaryPassword, '\0');
                        return CompletableFuture.completedFuture(null);
                    }
                    Account account = optAccount.get();
                    if (account.getUuid().equals(actor)) {
                        return CompletableFuture.failedFuture(new IllegalArgumentException("Use changepassword for your own account"));
                    }
                    return passwordService.hashPasswordAsync(temporaryPassword)
                            .thenCompose(hash -> {
                                Instant passwordChangedAt = credentialTime(account);
                                return accountRepository.updatePasswordHash(account.getId(), account.getPasswordHash(),
                                                hash, passwordChangedAt, expiresAt)
                                        .thenCompose(update -> {
                                            if (!update.updated()) return CompletableFuture.failedFuture(new IllegalStateException("Account changed"));
                                            recordLocalReset(account.getId(), passwordChangedAt, expiresAt);
                                            sessionService.forgetSaved(account);
                                            notifyCommitted(onCommitted, account.getUuid());
                                            return update.disabledTwoFactor() ? auditAfterCommit(securityService.logSecurityEvent(account.getId(),
                                                    SecurityEventType.TWO_FACTOR_DISABLED, null, "{\"reason\":\"administrator_reset\"}"))
                                                    : CompletableFuture.completedFuture(null);
                                        })
                                        .thenCompose(v -> clearAfterCommit(normalized))
                                        .thenCompose(v -> auditAfterCommit(securityService.logSecurityEvent(account.getId(),
                                                SecurityEventType.TEMPORARY_PASSWORD_ISSUED, null, actorMetadata(actor, null))))
                                        .thenApply(v -> {
                                            TemporaryPasswordReset reset = new TemporaryPasswordReset(
                                                    account.getUuid(), account.getId(), passwordChangedAt,
                                                    temporaryPassword, expiresAt);
                                            Arrays.fill(temporaryPassword, '\0');
                                            return reset;
                                        });
                            });
                })
                .whenComplete((result, error) -> {
                    if (error != null || result == null) {
                        Arrays.fill(temporaryPassword, '\0');
                    }
                });
    }

    /** Checks the committed account and credential revision before a platform delivers the secret. */
    public CompletableFuture<Boolean> isTemporaryPasswordCurrent(TemporaryPasswordReset reset) {
        return accountRepository.findByUuid(reset.getPlayerUuid()).thenApply(found -> {
            Instant now = Instant.now();
            return !reset.isExpired(now) && found.filter(account -> account.getId().equals(reset.getAccountId())
                    && account.getPasswordChangedAt().equals(reset.getPasswordChangedAt())
                    && account.isPasswordChangeRequired()
                    && account.getTemporaryPasswordExpiresAt() != null
                    && !account.isTemporaryPasswordExpired(now)).isPresent();
        });
    }

    // Orders same-server resets, password changes, and deletions against queued delivery; cross-server ordering still relies on isTemporaryPasswordCurrent.
    public boolean isTemporaryPasswordLocallyCurrent(TemporaryPasswordReset reset) {
        if (reset == null || reset.isExpired(Instant.now())) return false;
        LocalResetState state = reset.getAccountId() == null ? null : localResetStates.get(reset.getAccountId());
        return state == null || state.passwordChangedAt().equals(reset.getPasswordChangedAt());
    }

    private void recordLocalReset(Long accountId, Instant passwordChangedAt, Instant retainUntil) {
        if (accountId == null) return;
        Instant now = Instant.now();
        localResetStates.compute(accountId, (id, existing) -> {
            if (existing != null && now.isBefore(existing.retainUntil())
                    && passwordChangedAt.isBefore(existing.passwordChangedAt())) {
                return existing;
            }
            Instant retention = existing != null && existing.retainUntil().isAfter(retainUntil)
                    ? existing.retainUntil() : retainUntil;
            return new LocalResetState(passwordChangedAt, retention);
        });
        if (localResetStates.size() > 1024) {
            localResetStates.entrySet().removeIf(entry -> !now.isBefore(entry.getValue().retainUntil()));
        }
    }

    private void invalidateLocalReset(Long accountId, Instant passwordChangedAt) {
        if (accountId == null) return;
        localResetStates.computeIfPresent(accountId, (id, existing) ->
                passwordChangedAt.isBefore(existing.passwordChangedAt())
                        ? existing : new LocalResetState(passwordChangedAt, existing.retainUntil()));
    }

    public CompletableFuture<Boolean> isRegistered(UUID playerUuid) {
        return accountRepository.findByUuid(playerUuid).thenApply(Optional::isPresent);
    }

    public CompletableFuture<Boolean> unlockAccount(String username, UUID actor) {
        String normalized = UsernameNormalizer.normalize(username);
        return accountRepository.findByUsernameNormalized(normalized)
                .thenCompose(optAccount -> {
                    if (optAccount.isEmpty()) return CompletableFuture.completedFuture(false);
                    Account account = optAccount.get();
                    return accountRepository.unlock(account.getId(), Instant.now())
                            .thenCompose(updated -> updated
                                    ? clearAfterCommit(normalized)
                                            .thenCompose(v -> auditAfterCommit(securityService.logSecurityEvent(account.getId(),
                                                    SecurityEventType.ACCOUNT_UNLOCKED, null, actorMetadata(actor, null))))
                                            .thenApply(v -> true)
                                    : CompletableFuture.completedFuture(false));
                });
    }

    /** Deletes the account and revokes its sessions; yields the owner's UUID if an account was deleted. */
    public CompletableFuture<Optional<UUID>> unregisterAccount(String username, UUID actor) {
        return unregisterAccount(username, actor, uuid -> { });
    }

    public CompletableFuture<Optional<UUID>> unregisterAccount(String username, UUID actor, Consumer<UUID> onCommitted) {
        String normalized = UsernameNormalizer.normalize(username);
        return accountRepository.findByUsernameNormalized(normalized)
                .thenCompose(optAccount -> {
                    if (optAccount.isEmpty()) return CompletableFuture.completedFuture(Optional.<UUID>empty());
                    Account account = optAccount.get();
                    return accountRepository.delete(account.getId())
                            .thenCompose(deleted -> {
                                if (deleted) {
                                    // The account row is gone, so the event carries its name instead of its id.
                                    invalidateLocalReset(account.getId(), Instant.MAX);
                                    sessionService.forgetSaved(account.getUuid(), account.getId());
                                    notifyCommitted(onCommitted, account.getUuid());
                                    return clearAfterCommit(normalized)
                                            .thenCompose(v -> auditAfterCommit(securityService.logSecurityEvent(null,
                                                    SecurityEventType.ADMIN_ACTION, null,
                                                    actorMetadata(actor, account.getUsernameNormalized()))))
                                            .thenApply(v -> Optional.of(account.getUuid()));
                                }
                                return CompletableFuture.completedFuture(Optional.<UUID>empty());
                            });
                });
    }

    private void notifyCommitted(Consumer<UUID> onCommitted, UUID uuid) {
        if (onCommitted == null) return;
        try {
            onCommitted.accept(uuid);
        } catch (RuntimeException error) {
            if (logger != null) logger.severe("Account updated, but local authorization could not be revoked ("
                    + FailureDiagnostics.causeTypes(error) + ").");
        }
    }

    // Both values are safe inside JSON as they are: a UUID, and a name limited to [a-z0-9_].
    private static String actorMetadata(UUID actor, String unregistered) {
        return "{\"actor\":\"" + (actor == null ? "console" : actor) + "\""
                + (unregistered == null ? "" : ",\"unregistered\":\"" + unregistered + "\"") + "}";
    }

    public SessionService getSessionService() {
        return sessionService;
    }

    private static boolean constantTimeEquals(char[] left, char[] right) {
        if (left == null || right == null) return false;
        int difference = left.length ^ right.length;
        int length = Math.max(left.length, right.length);
        for (int i = 0; i < length; i++) {
            char leftChar = i < left.length ? left[i] : 0;
            char rightChar = i < right.length ? right[i] : 0;
            difference |= leftChar ^ rightChar;
        }
        return difference == 0;
    }
}
