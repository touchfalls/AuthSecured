package io.github.touchfalls.authsecured.application;

import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.domain.auth.AuthState;
import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.infrastructure.config.LocalizationManager;
import io.github.touchfalls.authsecured.infrastructure.security.IpHashService;
import io.github.touchfalls.authsecured.ports.AuthPlatform;
import io.github.touchfalls.authsecured.ports.UnifiedCommandExecutor;
import io.github.touchfalls.authsecured.util.FailureDiagnostics;

import java.time.Instant;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/**
 * Unified implementation of command processing logic across all platforms.
 */
public class UnifiedCommandServiceImpl implements UnifiedCommandExecutor {

    private final AuthService authService;
    private final AuthPlatform platform;
    private final LocalizationManager localizationManager;
    private final IpHashService ipHashService;
    private final AuthenticationTimeoutService authenticationTimeoutService;

    public UnifiedCommandServiceImpl(AuthService authService, AuthPlatform platform, LocalizationManager localizationManager, IpHashService ipHashService) {
        this(authService, platform, localizationManager, ipHashService, null);
    }

    public UnifiedCommandServiceImpl(AuthService authService, AuthPlatform platform,
                                     LocalizationManager localizationManager, IpHashService ipHashService,
                                     AuthenticationTimeoutService authenticationTimeoutService) {
        this.authService = authService;
        this.platform = platform;
        this.localizationManager = localizationManager;
        this.ipHashService = ipHashService;
        this.authenticationTimeoutService = authenticationTimeoutService;
    }

    // A logout or reset invalidates callbacks even when the network connection stays open.
    private final Map<UUID, Object> generations = new java.util.concurrent.ConcurrentHashMap<>();

    private Object generation(UUID uuid) {
        return generations.computeIfAbsent(uuid, ignored -> new Object());
    }

    private void authenticated(UUID uuid, Session session) {
        clearPendingLogin(uuid);
        if (session != null) authService.getSessionService().bind(session);
        platform.getRestrictionAdapter().setPlayerAuthenticated(uuid);
        clearAuthenticationTimeout(uuid);
    }

    private void warnFailures(UUID uuid, int count) {
        if (count > 0) platform.sendMessage(uuid, message(uuid, "messages.login-failed-attempts-notice",
                "&eWarning: &f{count} &efailed login attempt(s) occurred since your last login.",
                Map.of("count", String.valueOf(count))));
    }

    @Override
    public void restoreOnJoin(UUID uuid, String name, byte[] ipHash, java.util.function.Consumer<Runnable> schedule) {
        Object generation = generation(uuid);
        authService.restoreWithDetails(uuid, name, ipHash).thenCompose(outcome -> {
            if (outcome.result() == AuthResult.SUCCESS || outcome.result() == AuthResult.SUCCESS_NEW_ADDRESS) {
                schedule.accept(() -> {
                    if (generation != generations.get(uuid)) return;
                    if (outcome.session() != null && (!outcome.session().isValid(Instant.now())
                            || !authService.getSessionService().canRestoreLocally(outcome.session()))) {
                        platform.sendMessage(uuid, message(uuid, "messages.login-prompt"));
                        return;
                    }
                    authenticated(uuid, outcome.session());
                    verifyRestoredSession(outcome.session());
                    platform.sendMessage(uuid, message(uuid, "messages.session-restored"));
                    if (outcome.result() == AuthResult.SUCCESS_NEW_ADDRESS) {
                        platform.sendMessage(uuid, message(uuid, "messages.login-new-address"));
                    }
                    warnFailures(uuid, outcome.failedAttempts());
                });
                return CompletableFuture.completedFuture(null);
            }
            return authService.isRegistered(uuid).thenAccept(registered -> schedule.accept(() -> {
                if (generation == generations.get(uuid)) platform.sendMessage(uuid, message(uuid,
                        registered ? "messages.login-prompt" : "messages.register-prompt"));
            }));
        }).exceptionally(error -> {
            logFailure("Session restore", error);
            return null;
        });
    }

    // Ordering invariant: confirmRestore starts strictly after authenticated() binds the session on
    // the player thread, so any cross-server revocation committed beforehand is observed and revokes
    // access, while a local /sessions revoke replaces the bound object so unbindIfCurrent leaves it logged in.
    private void verifyRestoredSession(Session session) {
        if (session == null) return;
        SessionService sessions = authService.getSessionService();
        if (sessions == null) return;
        CompletableFuture<Boolean> confirmed = sessions.confirmRestore(session);
        if (confirmed == null) return;
        confirmed.whenComplete((valid, error) -> {
            if (error != null) logFailure("Session restore confirmation", error);
            if (error != null || !Boolean.TRUE.equals(valid)) {
                revokeStaleConnection(session);
            }
        });
    }

    private void discardDroppedSession(Session session) {
        if (session == null) return;
        SessionService sessions = authService.getSessionService();
        if (sessions != null) sessions.revokeCancelledSession(session);
    }

    private void runSessionTask(UUID playerUuid, Session session, Runnable task) {
        if (session == null) {
            platform.runTaskForPlayer(playerUuid, task);
        } else {
            platform.runTaskForPlayer(playerUuid, task, () -> discardDroppedSession(session));
        }
    }

    @Override
    public CompletableFuture<Void> executeRegister(UUID playerUuid, String playerName, char[] password, char[] confirmPassword, String ipAddress) {
        if (platform.getRestrictionAdapter().isAuthenticated(playerUuid)) {
            if (password != null) Arrays.fill(password, ' ');
            if (confirmPassword != null) Arrays.fill(confirmPassword, ' ');
            platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                    message(playerUuid, "messages.already-authenticated", "&cYou are already authenticated!")));
            return CompletableFuture.completedFuture(null);
        }
        if (!Arrays.equals(password, confirmPassword)) {
            platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                    message(playerUuid, "messages.passwords-dont-match", "§cPasswords do not match!")));
            if (password != null) Arrays.fill(password, ' ');
            if (confirmPassword != null) Arrays.fill(confirmPassword, ' ');
            return CompletableFuture.completedFuture(null);
        }
        byte[] ipHash = ipHashService.hashIp(ipAddress);
        Object connectionToken = platform.currentConnectionToken(playerUuid);
        if (connectionToken == null) {
            if (password != null) Arrays.fill(password, ' ');
            if (confirmPassword != null) Arrays.fill(confirmPassword, ' ');
            return CompletableFuture.completedFuture(null);
        }
        Object generation = generation(playerUuid);
        return authService.registerWithDetails(playerUuid, playerName, password, ipHash)
                .thenAccept(outcome -> {
                    if (generation != generations.get(playerUuid)) {
                        discardDroppedSession(outcome.session());
                        return;
                    }
                    runSessionTask(playerUuid, outcome.session(), () -> {
                        AuthResult result = outcome.result();
                        if (generation != generations.get(playerUuid) || connectionToken != platform.currentConnectionToken(playerUuid)) {
                            discardDroppedSession(outcome.session());
                            return;
                        }
                        if (result == AuthResult.SUCCESS || result == AuthResult.SUCCESS_NEW_ADDRESS) {
                            authenticated(playerUuid, outcome.session());
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.register-success"));
                        } else if (result == AuthResult.REGISTERED_LOGIN_REQUIRED) {
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.register-login-required"));
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.login-prompt"));
                        } else {
                            String msgKey = switch (result) {
                                case ALREADY_REGISTERED -> "messages.already-registered";
                                case VALIDATION_FAILED -> "messages.password-policy-failed";
                                case RATE_LIMITED -> "messages.rate-limited";
                                default -> "messages.error";
                            };
                            platform.sendMessage(playerUuid, message(playerUuid, msgKey, "",
                                    Map.of("min", String.valueOf(authService.getPasswordMinLength()))));
                        }
                    });
                })
                .exceptionally(throwable -> {
                    logFailure("Registration command", throwable);
                    platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, message(playerUuid, "messages.error")));
                    return null;
                })
                .whenComplete((v, ex) -> {
                    if (password != null) Arrays.fill(password, ' ');
                    if (confirmPassword != null) Arrays.fill(confirmPassword, ' ');
                });
    }

    @Override
    public CompletableFuture<Void> executeLogin(UUID playerUuid, String playerName, char[] password, String ipAddress) {
        if (platform.getRestrictionAdapter().isAuthenticated(playerUuid)) {
            if (password != null) Arrays.fill(password, ' ');
            platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                    message(playerUuid, "messages.already-authenticated", "&cYou are already logged in!")));
            return CompletableFuture.completedFuture(null);
        }
        byte[] ipHash = ipHashService.hashIp(ipAddress);
        Object connectionToken = platform.currentConnectionToken(playerUuid);
        if (connectionToken == null) {
            if (password != null) Arrays.fill(password, ' ');
            return CompletableFuture.completedFuture(null);
        }
        Object generation = generation(playerUuid);
        return authService.loginWithDetails(playerUuid, playerName, password, ipHash)
                .thenAccept(outcome -> {
                    if (generation != generations.get(playerUuid)) {
                        discardDroppedSession(outcome.session());
                        return;
                    }
                    runSessionTask(playerUuid, outcome.session(), () -> {
                        if (generation != generations.get(playerUuid) || connectionToken != platform.currentConnectionToken(playerUuid)) {
                            discardDroppedSession(outcome.session());
                            return;
                        }
                        AuthResult result = outcome.result();
                        if (result == AuthResult.SUCCESS || result == AuthResult.SUCCESS_NEW_ADDRESS) {
                            authenticated(playerUuid, outcome.session());
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.login-success"));
                            if (result == AuthResult.SUCCESS_NEW_ADDRESS) {
                                platform.sendMessage(playerUuid, message(playerUuid, "messages.login-new-address",
                                        "&eYou logged in from a different address than last time. "
                                                + "If this was not you, change your password."));
                            }
                            warnFailures(playerUuid, outcome.failedAttempts());
                        } else if (result == AuthResult.TWO_FACTOR_REQUIRED) {
                            rememberPendingLogin(playerUuid, connectionToken, outcome.pendingPasswordChangedAt());
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-required"));
                        } else {
                            if (result == AuthResult.PASSWORD_CHANGE_REQUIRED) {
                                platform.getRestrictionAdapter().setPasswordChangeRequired(playerUuid);
                            }
                            String msgKey = switch (result) {
                                case ACCOUNT_NOT_FOUND, NOT_REGISTERED, INVALID_PASSWORD -> "messages.login-failed";
                                case ACCOUNT_LOCKED -> "messages.account-locked";
                                case RATE_LIMITED -> "messages.rate-limited";
                                case PASSWORD_CHANGE_REQUIRED -> "messages.temporary-password-change-required";
                                case TEMPORARY_PASSWORD_EXPIRED -> "messages.temporary-password-expired";
                                default -> "messages.error";
                            };
                            platform.sendMessage(playerUuid, message(playerUuid, msgKey, "",
                                    Map.of("min", String.valueOf(authService.getPasswordMinLength()))));
                        }
                    });
                })
                .exceptionally(throwable -> {
                    logFailure("Login command", throwable);
                    platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, message(playerUuid, "messages.error")));
                    return null;
                })
                .whenComplete((v, ex) -> {
                    if (password != null) Arrays.fill(password, ' ');
                });
    }

    @Override
    public CompletableFuture<Void> executeChangePassword(UUID playerUuid, String playerName, char[] oldPassword,
                                                        char[] newPassword, String ipAddress) {
        AuthState state = platform.getRestrictionAdapter().getAuthState(playerUuid);
        if (state != AuthState.AUTHENTICATED && state != AuthState.PASSWORD_CHANGE_REQUIRED) {
            // Before login the command only completes the temporary-password flow.
            if (oldPassword != null) Arrays.fill(oldPassword, ' ');
            if (newPassword != null) Arrays.fill(newPassword, ' ');
            platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                    message(playerUuid, "messages.changepass-login-first",
                            "&cLog in with /login <password> before changing your password.")));
            return CompletableFuture.completedFuture(null);
        }
        byte[] ipHash = ipHashService.hashIp(ipAddress);
        Object connectionToken = platform.currentConnectionToken(playerUuid);
        if (connectionToken == null) {
            if (oldPassword != null) Arrays.fill(oldPassword, ' ');
            if (newPassword != null) Arrays.fill(newPassword, ' ');
            return CompletableFuture.completedFuture(null);
        }
        Object generation = generation(playerUuid);
        return authService.changePasswordWithDetails(playerUuid, playerName, oldPassword, newPassword, ipHash)
                .thenAccept(outcome -> {
                    if (generation != generations.get(playerUuid)) {
                        discardDroppedSession(outcome.session());
                        return;
                    }
                    runSessionTask(playerUuid, outcome.session(), () -> {
                        AuthResult result = outcome.result();
                        if (generation != generations.get(playerUuid) || connectionToken != platform.currentConnectionToken(playerUuid)) {
                            discardDroppedSession(outcome.session());
                            return;
                        }
                        if (result == AuthResult.SUCCESS || result == AuthResult.SUCCESS_NEW_ADDRESS) {
                            authenticated(playerUuid, outcome.session());
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.changepass-success"));
                        } else if (result == AuthResult.PASSWORD_CHANGED_LOGIN_REQUIRED) {
                            clearPendingLogin(playerUuid);
                            platform.getRestrictionAdapter().setPlayerUnauthenticated(playerUuid, null);
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.changepass-success"));
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.login-prompt"));
                        } else {
                            String msgKey = switch (result) {
                                case INVALID_PASSWORD, ACCOUNT_NOT_FOUND -> "messages.old-password-invalid";
                                case PASSWORD_UNCHANGED -> "messages.password-unchanged";
                                case VALIDATION_FAILED -> "messages.password-policy-failed";
                                case RATE_LIMITED -> "messages.rate-limited";
                                case ACCOUNT_LOCKED -> "messages.account-locked";
                                case TEMPORARY_PASSWORD_EXPIRED -> "messages.temporary-password-expired";
                                default -> "messages.error";
                            };
                            platform.sendMessage(playerUuid, message(playerUuid, msgKey, "",
                                    Map.of("min", String.valueOf(authService.getPasswordMinLength()))));
                        }
                    });
                })
                .exceptionally(throwable -> {
                    logFailure("Password change command", throwable);
                    platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, message(playerUuid, "messages.error")));
                    return null;
                })
                .whenComplete((v, ex) -> {
                    if (oldPassword != null) Arrays.fill(oldPassword, ' ');
                    if (newPassword != null) Arrays.fill(newPassword, ' ');
                });
    }

    private void logFailure(String operation, Throwable error) {
        platform.getLogger().severe(operation + " failed internally ("
                + FailureDiagnostics.causeTypes(error) + "). Sensitive details are hidden.");
    }

    @Override
    public CompletableFuture<Void> executeLogout(UUID playerUuid) {
        if (!platform.getRestrictionAdapter().isAuthenticated(playerUuid)) {
            platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                    message(playerUuid, "messages.must-auth", "&cYou are not authenticated!")));
            return CompletableFuture.completedFuture(null);
        }
        Object token = platform.currentConnectionToken(playerUuid);
        if (token == null) return CompletableFuture.completedFuture(null);
        clearPendingLogin(playerUuid);
        Object generation = generation(playerUuid);
        // The revocation captures the bound session before local authorization is cleared.
        var revocation = authService.revokeSavedSessions(playerUuid);
        authService.getSessionService().forget(playerUuid);
        platform.getRestrictionAdapter().setPlayerUnauthenticated(playerUuid, null);
        if (authenticationTimeoutService != null) authenticationTimeoutService.start(playerUuid);
        return revocation.handle((ignored, error) -> {
            if (error != null) logFailure("Logout command", error);
            platform.runTaskForPlayer(playerUuid, () -> {
                if (token != platform.currentConnectionToken(playerUuid)
                        || generation != generations.get(playerUuid)) return;
                platform.sendMessage(playerUuid, error == null
                        ? message(playerUuid, "messages.logged-out")
                        : message(playerUuid, "messages.logged-out-deferred",
                                "&eYou have been logged out on this server, but the database could not be reached. Auto-restore of affected sessions is blocked here and revocation will retry automatically."));
                warnIncompleteRevocation(playerUuid, error);
            });
            return null;
        });
    }

    /** A login that passed the password step and now waits for an authenticator code. */
    private record PendingTwoFactor(Object connectionToken, Instant expiresAt, Instant passwordChangedAt) { }

    private static final java.time.Duration TWO_FACTOR_WINDOW = java.time.Duration.ofMinutes(5);
    private final java.util.LinkedHashMap<UUID, PendingTwoFactor> pendingTwoFactor = new java.util.LinkedHashMap<>();

    private synchronized void rememberPendingLogin(UUID uuid, Object token, Instant passwordChangedAt) {
        pendingTwoFactor.putLast(uuid, new PendingTwoFactor(token, Instant.now().plus(TWO_FACTOR_WINDOW), passwordChangedAt));
        if (pendingTwoFactor.size() > 10_000) pendingTwoFactor.pollFirstEntry();
    }

    private synchronized PendingTwoFactor pendingLogin(UUID uuid) {
        PendingTwoFactor pending = pendingTwoFactor.get(uuid);
        if (pending != null && !Instant.now().isBefore(pending.expiresAt())) {
            pendingTwoFactor.remove(uuid);
            return null;
        }
        return pending;
    }

    @Override
    public synchronized void clearPendingLogin(UUID uuid) {
        generations.remove(uuid);
        pendingTwoFactor.remove(uuid);
        SessionService sessions = authService.getSessionService();
        if (sessions != null) sessions.invalidateOperationGeneration(uuid);
    }

    @Override
    public CompletableFuture<Void> executeTwoFactor(UUID playerUuid, String playerName, String[] args, String ipAddress) {
        TwoFactorService twoFactor = authService.getTwoFactorService();
        if (twoFactor == null) {
            return replyTo(playerUuid, "messages.two-factor-unavailable");
        }
        boolean authenticated = platform.getRestrictionAdapter().isAuthenticated(playerUuid);
        String first = args.length == 0 ? "" : args[0].toLowerCase(Locale.ROOT);
        byte[] ipHash = ipHashService.hashIp(ipAddress);

        if (!authenticated) {
            // Before login the only thing /2fa does is take the code of a login that passed its password.
            PendingTwoFactor pending = pendingLogin(playerUuid);
            if (args.length != 1 || pending == null
                    || pending.connectionToken() != platform.currentConnectionToken(playerUuid)) {
                return replyTo(playerUuid, args.length == 0 ? "messages.two-factor-usage" : "messages.two-factor-nothing-to-verify");
            }
            Object connectionToken = pending.connectionToken();
            return twoFactor.verifyLogin(playerUuid, args[0], ipHash, pending.passwordChangedAt())
                    .thenAccept(outcome -> {
                        if (pendingLogin(playerUuid) != pending) {
                            discardDroppedSession(outcome.session());
                            return;
                        }
                        runSessionTask(playerUuid, outcome.session(), () -> {
                            if (connectionToken == null || connectionToken != platform.currentConnectionToken(playerUuid)
                                    || pendingLogin(playerUuid) != pending) {
                                discardDroppedSession(outcome.session());
                                return;
                            }
                            if (outcome.status() == TwoFactorService.Status.OK) {
                                authenticated(playerUuid, outcome.session());
                                platform.sendMessage(playerUuid, message(playerUuid, "messages.login-success"));
                                if (outcome.newAddress()) {
                                    platform.sendMessage(playerUuid, message(playerUuid, "messages.login-new-address"));
                                }
                                warnFailures(playerUuid, outcome.previousFailedAttempts());
                                if (outcome.remainingBackupCodes() >= 0
                                        && outcome.remainingBackupCodes() <= TwoFactorService.LOW_BACKUP_CODES_THRESHOLD) {
                                    platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-backup-low",
                                            "&eOnly &f{count} &ebackup code(s) left. Regenerate them with &b/2fa regenerate <code>&e.",
                                            Map.of("count", String.valueOf(outcome.remainingBackupCodes()))));
                                }
                            } else {
                                platform.sendMessage(playerUuid, message(playerUuid, twoFactorKey(outcome.status())));
                            }
                        });
                    })
                    .exceptionally(throwable -> twoFactorFailed(playerUuid, throwable));
        }

        Object connectionToken = platform.currentConnectionToken(playerUuid);
        if (connectionToken == null) return CompletableFuture.completedFuture(null);
        Object generation = generation(playerUuid);
        SessionService sessions = authService.getSessionService();
        Instant expectedCredentialTime = sessions == null ? null : sessions.onlineCredentialTime(playerUuid);
        CompletableFuture<TwoFactorService.Outcome> result;
        switch (first) {
            case "enable" -> result = expectedCredentialTime != null
                    ? twoFactor.beginSetup(playerUuid, expectedCredentialTime)
                    : twoFactor.beginSetup(playerUuid);
            case "confirm" -> result = args.length == 2
                    ? (expectedCredentialTime != null
                            ? twoFactor.confirmSetup(playerUuid, args[1], ipHash, expectedCredentialTime)
                            : twoFactor.confirmSetup(playerUuid, args[1], ipHash))
                    : null;
            case "disable" -> result = args.length == 2
                    ? (expectedCredentialTime != null
                            ? twoFactor.disable(playerUuid, args[1], ipHash, expectedCredentialTime)
                            : twoFactor.disable(playerUuid, args[1], ipHash))
                    : null;
            case "regenerate" -> result = args.length == 2
                    ? (expectedCredentialTime != null
                            ? twoFactor.regenerateBackupCodes(playerUuid, args[1], ipHash, expectedCredentialTime)
                            : twoFactor.regenerateBackupCodes(playerUuid, args[1], ipHash))
                    : null;
            case "status", "" -> {
                return twoFactor.getStatus(playerUuid)
                        .thenAccept(status -> platform.runTaskForPlayer(playerUuid, () -> {
                            if (!canReplyToTwoFactorManagement(playerUuid, connectionToken, generation)) return;
                            if (!status.enabled()) {
                                platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-status-off"));
                                return;
                            }
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-status-on"));
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-backup-remaining",
                                    "&7Backup codes remaining: &f{count}",
                                    Map.of("count", String.valueOf(status.backupCodesRemaining()))));
                            if (status.backupCodesRemaining() <= TwoFactorService.LOW_BACKUP_CODES_THRESHOLD) {
                                platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-backup-low",
                                        "&eOnly &f{count} &ebackup code(s) left. Regenerate them with &b/2fa regenerate <code>&e.",
                                        Map.of("count", String.valueOf(status.backupCodesRemaining()))));
                            }
                        }))
                        .exceptionally(throwable -> twoFactorFailed(playerUuid, throwable));
            }
            default -> result = null;
        }
        if (result == null) {
            return replyTo(playerUuid, "messages.two-factor-usage");
        }
        return result.thenAccept(outcome -> platform.runTaskForPlayer(playerUuid, () -> {
                    if (!canReplyToTwoFactorManagement(playerUuid, connectionToken, generation)) return;
                    if (outcome.status() != TwoFactorService.Status.OK) {
                        platform.sendMessage(playerUuid, message(playerUuid, twoFactorKey(outcome.status())));
                    } else if ("enable".equals(first)) {
                        platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-setup", "",
                                Map.of("secret", outcome.secret())));
                        String linkTemplate = message(playerUuid, "messages.two-factor-setup-link", "");
                        int uriIndex = linkTemplate.indexOf("{uri}");
                        if (uriIndex >= 0 && uriIndex + 5 == linkTemplate.length()) {
                            platform.sendCopyableMessage(playerUuid, linkTemplate.substring(0, uriIndex), outcome.uri());
                        } else {
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-setup-link", "",
                                    Map.of("uri", outcome.uri())));
                        }
                        platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-setup-next"));
                    } else if ("confirm".equals(first)) {
                        platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-enabled"));
                        platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-backup-codes", "",
                                Map.of("codes", String.join("  ", outcome.backupCodes()))));
                    } else if ("regenerate".equals(first)) {
                        platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-backup-regenerated",
                                "&aOld backup codes were invalidated. Save these new backup codes, each works once:"));
                        platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-backup-codes", "",
                                Map.of("codes", String.join("  ", outcome.backupCodes()))));
                    } else {
                        platform.sendMessage(playerUuid, message(playerUuid, "messages.two-factor-disabled"));
                    }
                }))
                .exceptionally(throwable -> twoFactorFailed(playerUuid, throwable));
    }

    private boolean canReplyToTwoFactorManagement(UUID uuid, Object connectionToken, Object generation) {
        return connectionToken == platform.currentConnectionToken(uuid)
                && platform.getRestrictionAdapter().isAuthenticated(uuid)
                && generation != null
                && generation == generations.get(uuid);
    }

    private static String twoFactorKey(TwoFactorService.Status status) {
        return switch (status) {
            case INVALID_CODE -> "messages.two-factor-invalid-code";
            case ALREADY_ENABLED -> "messages.two-factor-already-enabled";
            case NOT_ENABLED -> "messages.two-factor-not-enabled";
            case NO_PENDING -> "messages.two-factor-no-pending";
            case RATE_LIMITED -> "messages.rate-limited";
            case ACCOUNT_LOCKED -> "messages.account-locked";
            default -> "messages.error";
        };
    }

    private CompletableFuture<Void> replyTo(UUID playerUuid, String key) {
        platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, message(playerUuid, key)));
        return CompletableFuture.completedFuture(null);
    }

    private Void twoFactorFailed(UUID playerUuid, Throwable throwable) {
        logFailure("Two-factor command", throwable);
        for (Throwable cause = throwable; cause != null; cause = cause.getCause()) {
            if (cause instanceof javax.crypto.AEADBadTagException) {
                platform.getLogger().severe("A stored two-factor secret cannot be decrypted: AUTHSECURED_IP_SECRET "
                        + "or ip-secret.key differs from the one it was saved with. Restore that secret, or run "
                        + "/authadmin resetpassword for the affected players.");
                break;
            }
        }
        platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, message(playerUuid, "messages.error")));
        return null;
    }

    @Override
    public CompletableFuture<Void> executeSessions(UUID playerUuid, boolean revoke) {
        if (!platform.getRestrictionAdapter().isAuthenticated(playerUuid)) {
            platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                    message(playerUuid, "messages.must-auth", "&cYou are not authenticated!")));
            return CompletableFuture.completedFuture(null);
        }
        SessionService sessions = authService.getSessionService();
        Object connectionToken = platform.currentConnectionToken(playerUuid);
        Object generation = generation(playerUuid);
        if (revoke) {
            return authService.revokeSavedSessions(playerUuid)
                    .handle((ignored, throwable) -> {
                        if (throwable != null) logFailure("Sessions command", throwable);
                        platform.runTaskForPlayer(playerUuid, () -> {
                            if (connectionToken == null || connectionToken != platform.currentConnectionToken(playerUuid)
                                    || generation != generations.get(playerUuid)
                                    || !platform.getRestrictionAdapter().isAuthenticated(playerUuid)) return;
                            platform.sendMessage(playerUuid,
                                    throwable == null
                                            ? message(playerUuid, "messages.sessions-revoked",
                                                    "&aAll saved sessions were ended. You stay logged in on this connection.")
                                            : message(playerUuid, "messages.sessions-revoke-deferred",
                                                    "&eThe database could not be reached. Auto-restore of affected sessions is blocked on this server and revocation will retry automatically."));
                            warnIncompleteRevocation(playerUuid, throwable);
                        });
                        return null;
                    });
        }
        return sessions.getActiveSessions(playerUuid)
                .handle((summary, throwable) -> {
                    if (throwable != null) logFailure("Sessions command", throwable);
                    platform.runTaskForPlayer(playerUuid, () -> {
                        if (connectionToken == null || connectionToken != platform.currentConnectionToken(playerUuid)
                                || generation != generations.get(playerUuid)) return;
                        if (throwable != null) {
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.error"));
                            return;
                        }
                        platform.sendMessage(playerUuid, message(playerUuid, "messages.sessions-count",
                                "&eActive saved sessions: &f{count}",
                                Map.of("count", String.valueOf(summary.count()))));
                        Instant now = Instant.now();
                        if (summary.count() > 0 && summary.expiresAt() != null && summary.expiresAt().isAfter(now)) {
                            long remaining = Math.max(1L, java.time.Duration.between(now, summary.expiresAt()).getSeconds());
                            String formatted = localizationManager.formatDuration(
                                    platform.getPlayerLocale(playerUuid), remaining);
                            platform.sendMessage(playerUuid, message(playerUuid, "messages.sessions-remaining",
                                    "&7Session expires in: &f{remaining}",
                                    Map.of("remaining", formatted)));
                        }
                    });
                    return null;
                });
    }

    @Override
    public void executeAuthStatus(UUID playerUuid) {
        AuthState state = platform.getRestrictionAdapter().getAuthState(playerUuid);
        String msg = state == AuthState.AUTHENTICATED
                ? message(playerUuid, "messages.auth-status-authenticated",
                "&aAuthentication status: authenticated.")
                : message(playerUuid, "messages.auth-status-required",
                "&cAuthentication status: login required.");
        platform.sendMessage(playerUuid, msg);
    }

    @Override
    public void revokeAuthentication(UUID playerUuid, String messageKey, String fallbackMessage) {
        if (playerUuid == null) return;
        clearPendingLogin(playerUuid);
        platform.runTaskForPlayer(playerUuid, () -> revokeOnline(playerUuid, messageKey, fallbackMessage));
    }

    public void revokeStaleConnection(Session session) {
        UUID uuid = session.getPlayerUuid();
        platform.runTaskForPlayer(uuid, () -> {
            if (authService.getSessionService().unbindIfCurrent(session)) {
                revokeOnline(uuid, "messages.account-changed", "&cYour account changed on another server. Please reconnect.");
            }
        });
    }

    private void revokeOnline(UUID uuid, String key, String fallback) {
        if (!platform.isPlayerOnline(uuid)) return;
        clearPendingLogin(uuid);
        authService.getSessionService().forget(uuid);
        platform.getRestrictionAdapter().setPlayerUnauthenticated(uuid, null);
        if (authenticationTimeoutService != null) authenticationTimeoutService.ensureStarted(uuid);
        platform.sendMessage(uuid, message(uuid, key, fallback));
    }

    private void warnIncompleteRevocation(UUID uuid, Throwable error) {
        while (error instanceof java.util.concurrent.CompletionException && error.getCause() != null) {
            error = error.getCause();
        }
        if (error instanceof SessionService.RevocationSnapshotUnavailable) {
            platform.sendMessage(uuid, message(uuid, "messages.sessions-revoke-incomplete",
                    "&eOnly known sessions will be retried. Once the database is available, log in and run /sessions revoke to end all saved sessions."));
        }
    }

    private String message(UUID playerUuid, String key) {
        return localizationManager.getMessageForLocale(platform.getPlayerLocale(playerUuid), key);
    }

    private String message(UUID playerUuid, String key, String defaultValue) {
        return localizationManager.getMessageForLocale(platform.getPlayerLocale(playerUuid), key, defaultValue);
    }

    private String message(UUID playerUuid, String key, String defaultValue, Map<String, String> placeholders) {
        return localizationManager.getMessageForLocale(
                platform.getPlayerLocale(playerUuid), key, defaultValue, placeholders);
    }

    private void clearAuthenticationTimeout(UUID playerUuid) {
        if (authenticationTimeoutService != null) {
            authenticationTimeoutService.clear(playerUuid);
        }
    }
}
