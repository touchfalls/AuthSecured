package io.github.touchfalls.authsecured.application;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.application.LoginService.LoginOutcome;
import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.AccountLimitExceededException;
import io.github.touchfalls.authsecured.ports.DuplicateAccountException;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.util.FailureDiagnostics;
import io.github.touchfalls.authsecured.util.UsernameNormalizer;

import java.util.UUID;
import java.util.concurrent.CompletableFuture;

public class RegistrationService {

    private final AccountRepository accountRepository;
    private final PasswordService passwordService;
    private final RateLimitService rateLimitService;
    private final SecurityService securityService;
    private final PlatformLogger logger;
    private final LoginService loginService;

    public RegistrationService(AccountRepository accountRepository, PasswordService passwordService,
                               RateLimitService rateLimitService, SecurityService securityService,
                               PlatformLogger logger, LoginService loginService) {
        this.loginService = loginService;
        this.accountRepository = accountRepository;
        this.passwordService = passwordService;
        this.rateLimitService = rateLimitService;
        this.securityService = securityService;
        this.logger = logger;
    }

    public CompletableFuture<AuthResult> register(UUID playerUuid, String username, char[] password, byte[] ipHash) {
        return registerWithDetails(playerUuid, username, password, ipHash).thenApply(LoginOutcome::result);
    }

    CompletableFuture<LoginOutcome> registerWithDetails(UUID playerUuid, String username, char[] password, byte[] ipHash) {
        if (playerUuid == null || ipHash == null || ipHash.length == 0) {
            return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.INTERNAL_ERROR));
        }
        if (!UsernameNormalizer.isValidUsername(username)) {
            return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.VALIDATION_FAILED));
        }

        if (!passwordService.validatePolicy(password) || PasswordService.matchesUsername(password, username)) {
            return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.VALIDATION_FAILED));
        }

        Object operationGeneration = loginService.currentOperationGeneration(playerUuid);
        return loginService.withPasswordLimit(playerUuid, ipHash, LoginOutcome.of(AuthResult.RATE_LIMITED),
                () -> registerOnce(playerUuid, username, password, ipHash, operationGeneration));
    }

    private CompletableFuture<LoginOutcome> registerOnce(UUID playerUuid, String username, char[] password,
                                                         byte[] ipHash, Object operationGeneration) {
        String normalizedUsername = UsernameNormalizer.normalize(username);

        return accountRepository.countAccountsByIpHash(ipHash)
                .thenCompose(count -> rateLimitService.isRegistrationAllowed(ipHash, count))
                .thenCompose(allowed -> {
                    if (!allowed) {
                        return securityService.logSecurityEvent(null, SecurityEventType.RATE_LIMIT_EXCEEDED,
                                        ipHash, "{\"reason\":\"registration_limit\"}")
                                .thenApply(ignored -> LoginOutcome.of(AuthResult.RATE_LIMITED));
                    }

                    return accountRepository.findByUsernameNormalized(normalizedUsername)
                            .thenCompose(existing -> existing.isPresent()
                                    ? CompletableFuture.completedFuture(existing)
                                    : accountRepository.findByUuid(playerUuid))
                            .thenCompose(existing -> {
                                if (existing.isPresent()) {
                                    return CompletableFuture.completedFuture(LoginOutcome.of(AuthResult.ALREADY_REGISTERED));
                                }
                                return passwordService.hashPasswordAsync(password)
                                        .thenCompose(hash -> accountRepository.save(
                                                Account.createNew(playerUuid, username, normalizedUsername, hash),
                                                ipHash, rateLimitService.getMaxRegistrationsPerIp()))
                                        .thenCompose(saved -> securityService.logSecurityEvent(
                                                        saved.getId(), SecurityEventType.REGISTER_SUCCESS, ipHash, "{}")
                                                .thenCompose(v -> operationGeneration == null
                                                        ? loginService.startSession(saved, ipHash)
                                                        : loginService.startSession(saved, ipHash, operationGeneration))
                                                .exceptionally(error -> {
                                                    if (logger != null) logger.warning("Account created, but session creation failed ("
                                                            + FailureDiagnostics.causeTypes(error) + ").");
                                                    return LoginOutcome.of(AuthResult.REGISTERED_LOGIN_REQUIRED);
                                                }));
                            });
                }).exceptionally(ex -> {
                    if (hasCause(ex, DuplicateAccountException.class)) return LoginOutcome.of(AuthResult.ALREADY_REGISTERED);
                    if (hasCause(ex, AccountLimitExceededException.class)) return LoginOutcome.of(AuthResult.RATE_LIMITED);
                    if (logger != null) logger.severe("Registration failed internally ("
                            + FailureDiagnostics.causeTypes(ex) + "). Sensitive details are hidden.");
                    return LoginOutcome.of(AuthResult.INTERNAL_ERROR);
                });
    }

    private static boolean hasCause(Throwable error, Class<? extends Throwable> type) {
        Throwable current = error;
        while (current != null) {
            if (type.isInstance(current)) return true;
            current = current.getCause();
        }
        return false;
    }
}
