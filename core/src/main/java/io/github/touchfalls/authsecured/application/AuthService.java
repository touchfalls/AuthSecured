package io.github.touchfalls.authsecured.application;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.infrastructure.security.SecureRandomProvider;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.util.FailureDiagnostics;
import io.github.touchfalls.authsecured.util.UsernameNormalizer;

import java.util.Optional;
import java.util.UUID;
import java.time.Instant;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;

public class AuthService {

    private final RegistrationService registrationService;
    private final LoginService loginService;
    private final PasswordService passwordService;
    private final SessionService sessionService;
    private final SecurityService securityService;
    private final AccountRepository accountRepository;
    private final PlatformLogger logger;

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

    public CompletableFuture<AuthResult> login(UUID playerUuid, String username, char[] password, byte[] ipHash) {
        return loginService.login(playerUuid, username, password, ipHash);
    }

    public CompletableFuture<LoginService.LoginOutcome> loginWithDetails(UUID playerUuid, String username,
                                                                         char[] password, byte[] ipHash) {
        return loginService.loginWithDetails(playerUuid, username, password, ipHash);
    }

    public CompletableFuture<AuthResult> restoreSession(UUID playerUuid, String username, byte[] ipHash) {
        return restoreSessionWithDetails(playerUuid, username, ipHash).thenApply(LoginService.LoginOutcome::result);
    }

    public CompletableFuture<LoginService.LoginOutcome> restoreSessionWithDetails(
            UUID playerUuid, String username, byte[] ipHash) {
        return sessionService.findValidSession(playerUuid, ipHash).thenCompose(found -> {
            if (found.isEmpty()) {
                return CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.NO_SESSION));
            }
            CompletableFuture<Boolean> addressChanged =
                    loginService.notePreviousAddress(found.get().getAccountId(), username, ipHash);
            CompletableFuture<Integer> failedAttempts = consumeFailedAttemptsForNotice(playerUuid);
            return addressChanged.thenCombine(failedAttempts, (changed, failures) ->
                    new LoginService.LoginOutcome(
                            changed ? AuthResult.SUCCESS_NEW_ADDRESS : AuthResult.SUCCESS, failures));
        });
    }

    private CompletableFuture<Integer> consumeFailedAttemptsForNotice(UUID playerUuid) {
        return accountRepository.findByUuid(playerUuid).thenCompose(opt -> {
            if (opt.isEmpty()) return CompletableFuture.completedFuture(0);
            Account account = opt.get();
            int failures = Math.max(0, account.getFailedLoginAttempts());
            if (failures == 0) return CompletableFuture.completedFuture(0);
            return accountRepository.resetFailedAttemptsAtomic(account.getId(), Instant.now())
                    .thenApply(ignored -> failures);
        }).exceptionally(error -> 0);
    }

    public CompletableFuture<Void> revokeSavedSessions(UUID playerUuid) {
        return sessionService.revokeActiveSessionForPlayer(playerUuid)
                .thenCompose(id -> id.map(accountId -> securityService.logSecurityEvent(
                                accountId, SecurityEventType.SESSION_REVOKED, null, "{}"))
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

    private CompletableFuture<Void> resetTwoFactor(Long accountId) {
        TwoFactorService twoFactor = twoFactorService;
        return twoFactor == null ? CompletableFuture.completedFuture(null) : twoFactor.resetForRecovery(accountId);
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
        if (!passwordService.validatePolicy(newPassword) || PasswordService.matchesUsername(newPassword, username)) {
            return CompletableFuture.completedFuture(AuthResult.VALIDATION_FAILED);
        }
        if (ipHash == null || ipHash.length == 0) {
            if (logger != null) {
                logger.severe("Password change rejected because the client IP is unavailable. Check proxy forwarding.");
            }
            return CompletableFuture.completedFuture(AuthResult.INTERNAL_ERROR);
        }

        return loginService.verifyCredentials(playerUuid, username, oldPassword, ipHash)
                .thenCompose(check -> {
                    if (!check.accepted()) {
                        return CompletableFuture.completedFuture(check.result());
                    }
                    Account account = check.account();
                    if (constantTimeEquals(oldPassword, newPassword)) {
                        return CompletableFuture.completedFuture(AuthResult.PASSWORD_UNCHANGED);
                    }
                    return passwordService.hashPasswordAsync(newPassword)
                            .thenCompose(newHash -> {
                                Instant now = Instant.now();
                                // A narrow write touches only the password columns, so it cannot
                                // undo a failed-attempt counter or lock written concurrently by a
                                // slow Argon2 hashing step elsewhere (see finding #4 of the audit).
                                return accountRepository.updatePasswordHash(account.getId(), newHash, now)
                                        .thenCompose(updated -> updated
                                                ? loginService.recordSuccessfulAuthentication(
                                                        account, check.usernameNormalized(), now)
                                                : CompletableFuture.failedFuture(
                                                        new IllegalStateException("Account update failed")))
                                        .thenCompose(v -> sessionService.revokeAllSessionsForAccount(account.getId()))
                                        .thenCompose(v -> securityService.logSecurityEvent(account.getId(), SecurityEventType.PASSWORD_CHANGE, ipHash, "{}"))
                                        .thenApply(v -> AuthResult.SUCCESS);
                            });
                }).exceptionally(ex -> {
                    if (logger != null) logger.severe("Password change failed internally ("
                            + FailureDiagnostics.causeTypes(ex) + "). Sensitive details are hidden.");
                    return AuthResult.INTERNAL_ERROR;
                });
    }

    /** @param actor the administrator's UUID, or null for the console */
    public CompletableFuture<TemporaryPasswordReset> issueTemporaryPassword(String username,
                                                                              int passwordLength,
                                                                              long expirySeconds,
                                                                              UUID actor) {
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
                    return passwordService.hashPasswordAsync(temporaryPassword)
                            .thenCompose(hash -> {
                                return accountRepository.setTemporaryPassword(
                                                account.getId(), hash, expiresAt, Instant.now())
                                        .thenCompose(updated -> updated
                                                ? sessionService.revokeAllSessionsForAccount(account.getId())
                                                : CompletableFuture.failedFuture(new IllegalStateException("Account update failed")))
                                        .thenCompose(v -> resetTwoFactor(account.getId()))
                                        .thenCompose(v -> loginService.clearRateLimit(normalized))
                                        .thenCompose(v -> securityService.logSecurityEvent(account.getId(),
                                                SecurityEventType.TEMPORARY_PASSWORD_ISSUED, null, actorMetadata(actor, null)))
                                        .thenApply(v -> {
                                            TemporaryPasswordReset reset = new TemporaryPasswordReset(
                                                    account.getUuid(), temporaryPassword, expiresAt);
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

    public CompletableFuture<Boolean> isPasswordChangeRequired(UUID playerUuid) {
        return accountRepository.findByUuid(playerUuid)
                .thenApply(account -> account.map(Account::isPasswordChangeRequired).orElse(false));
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
                                    ? loginService.clearRateLimit(normalized)
                                            .thenCompose(v -> securityService.logSecurityEvent(account.getId(),
                                                    SecurityEventType.ACCOUNT_UNLOCKED, null, actorMetadata(actor, null)))
                                            .thenApply(v -> true)
                                    : CompletableFuture.completedFuture(false));
                });
    }

    /** Deletes the account and revokes its sessions; yields the owner's UUID if an account was deleted. */
    public CompletableFuture<Optional<UUID>> unregisterAccount(String username, UUID actor) {
        String normalized = UsernameNormalizer.normalize(username);
        return accountRepository.findByUsernameNormalized(normalized)
                .thenCompose(optAccount -> {
                    if (optAccount.isEmpty()) return CompletableFuture.completedFuture(Optional.<UUID>empty());
                    Account account = optAccount.get();
                    return accountRepository.delete(account.getUuid())
                            .thenCompose(deleted -> {
                                if (deleted) {
                                    // The account row is gone, so the event carries its name instead of its id.
                                    return sessionService.revokeAllSessionsForAccount(account.getId())
                                            .thenCompose(v -> securityService.logSecurityEvent(null,
                                                    SecurityEventType.ADMIN_ACTION, null,
                                                    actorMetadata(actor, account.getUsernameNormalized())))
                                            .thenApply(v -> Optional.of(account.getUuid()));
                                }
                                return CompletableFuture.completedFuture(Optional.<UUID>empty());
                            });
                });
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
