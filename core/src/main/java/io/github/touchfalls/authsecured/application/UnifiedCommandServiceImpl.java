package io.github.touchfalls.authsecured.application;

import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.domain.auth.AuthState;
import io.github.touchfalls.authsecured.infrastructure.config.LocalizationManager;
import io.github.touchfalls.authsecured.infrastructure.security.IpHashService;
import io.github.touchfalls.authsecured.ports.AuthPlatform;
import io.github.touchfalls.authsecured.ports.UnifiedCommandExecutor;
import io.github.touchfalls.authsecured.util.FailureDiagnostics;

import java.time.Instant;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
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

    @Override
    public CompletableFuture<Void> executeRegister(UUID playerUuid, String playerName, char[] password, char[] confirmPassword, String ipAddress) {
        if (platform.getRestrictionAdapter().isAuthenticated(playerUuid)) {
            if (password != null) Arrays.fill(password, ' ');
            if (confirmPassword != null) Arrays.fill(confirmPassword, ' ');
            platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                    localizationManager.getMessage("messages.already-authenticated", "&cYou are already authenticated!")));
            return CompletableFuture.completedFuture(null);
        }
        if (!Arrays.equals(password, confirmPassword)) {
            platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                    localizationManager.getMessage("messages.passwords-dont-match", "§cPasswords do not match!")));
            if (password != null) Arrays.fill(password, ' ');
            if (confirmPassword != null) Arrays.fill(confirmPassword, ' ');
            return CompletableFuture.completedFuture(null);
        }
        byte[] ipHash = ipHashService.hashIp(ipAddress);
        Object connectionToken = platform.currentConnectionToken(playerUuid);
        return authService.register(playerUuid, playerName, password, ipHash)
                .thenAccept(result -> platform.runTaskForPlayer(playerUuid, () -> {
                    // A disconnect-and-reconnect under the same UUID while this was hashing must
                    // not authenticate the new connection with the old one's result (audit #6).
                    if (!Objects.equals(connectionToken, platform.currentConnectionToken(playerUuid))) return;
                    if (result == AuthResult.SUCCESS) {
                        platform.getRestrictionAdapter().setPlayerAuthenticated(playerUuid);
                        clearAuthenticationTimeout(playerUuid);
                        platform.sendMessage(playerUuid, localizationManager.getMessage("messages.register-success"));
                    } else {
                        String msgKey = switch (result) {
                            case ALREADY_REGISTERED -> "messages.already-registered";
                            case VALIDATION_FAILED -> "messages.password-policy-failed";
                            case RATE_LIMITED -> "messages.rate-limited";
                            default -> "messages.error";
                        };
                        platform.sendMessage(playerUuid, localizationManager.getMessage(msgKey, "",
                                Map.of("min", String.valueOf(authService.getPasswordMinLength()))));
                    }
                }))
                .exceptionally(throwable -> {
                    logFailure("Registration command", throwable);
                    platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, localizationManager.getMessage("messages.error")));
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
                    localizationManager.getMessage("messages.already-authenticated", "&cYou are already logged in!")));
            return CompletableFuture.completedFuture(null);
        }
        byte[] ipHash = ipHashService.hashIp(ipAddress);
        Object connectionToken = platform.currentConnectionToken(playerUuid);
        return authService.login(playerUuid, playerName, password, ipHash)
                .thenAccept(result -> platform.runTaskForPlayer(playerUuid, () -> {
                    // A disconnect-and-reconnect under the same UUID while this was hashing must
                    // not authenticate the new connection with the old one's result (audit #6).
                    if (!Objects.equals(connectionToken, platform.currentConnectionToken(playerUuid))) return;
                    if (result == AuthResult.SUCCESS || result == AuthResult.SUCCESS_NEW_ADDRESS) {
                        platform.getRestrictionAdapter().setPlayerAuthenticated(playerUuid);
                        clearAuthenticationTimeout(playerUuid);
                        platform.sendMessage(playerUuid, localizationManager.getMessage("messages.login-success"));
                        if (result == AuthResult.SUCCESS_NEW_ADDRESS) {
                            platform.sendMessage(playerUuid, localizationManager.getMessage("messages.login-new-address",
                                    "&eYou logged in from a different address than last time. "
                                            + "If this was not you, change your password."));
                        }
                    } else if (result == AuthResult.TWO_FACTOR_REQUIRED) {
                        pendingTwoFactor.put(playerUuid, new PendingTwoFactor(connectionToken,
                                Instant.now().plus(TWO_FACTOR_WINDOW)));
                        platform.sendMessage(playerUuid, localizationManager.getMessage("messages.two-factor-required"));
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
                        platform.sendMessage(playerUuid, localizationManager.getMessage(msgKey, "",
                                Map.of("min", String.valueOf(authService.getPasswordMinLength()))));
                    }
                }))
                .exceptionally(throwable -> {
                    logFailure("Login command", throwable);
                    platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, localizationManager.getMessage("messages.error")));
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
                    localizationManager.getMessage("messages.changepass-login-first",
                            "&cLog in with /login <password> before changing your password.")));
            return CompletableFuture.completedFuture(null);
        }
        byte[] ipHash = ipHashService.hashIp(ipAddress);
        Object connectionToken = platform.currentConnectionToken(playerUuid);
        return authService.changePassword(playerUuid, playerName, oldPassword, newPassword, ipHash)
                .thenAccept(result -> platform.runTaskForPlayer(playerUuid, () -> {
                    // A disconnect-and-reconnect under the same UUID while this was hashing must
                    // not authenticate the new connection with the old one's result (audit #6).
                    if (!Objects.equals(connectionToken, platform.currentConnectionToken(playerUuid))) return;
                    if (result == AuthResult.SUCCESS) {
                        platform.getRestrictionAdapter().setPlayerAuthenticated(playerUuid);
                        clearAuthenticationTimeout(playerUuid);
                        platform.sendMessage(playerUuid, localizationManager.getMessage("messages.changepass-success"));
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
                        platform.sendMessage(playerUuid, localizationManager.getMessage(msgKey, "",
                                Map.of("min", String.valueOf(authService.getPasswordMinLength()))));
                    }
                }))
                .exceptionally(throwable -> {
                    logFailure("Password change command", throwable);
                    platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, localizationManager.getMessage("messages.error")));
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
                    localizationManager.getMessage("messages.must-auth", "&cYou are not authenticated!")));
            return CompletableFuture.completedFuture(null);
        }
        return authService.revokeSavedSessions(playerUuid)
                .whenComplete((ignored, throwable) -> platform.runTaskForPlayer(playerUuid, () -> {
                    platform.getRestrictionAdapter().setPlayerUnauthenticated(playerUuid, null);
                    if (authenticationTimeoutService != null) {
                        authenticationTimeoutService.start(playerUuid);
                    }
                    String key = throwable == null ? "messages.logged-out" : "messages.error";
                    platform.sendMessage(playerUuid, localizationManager.getMessage(key));
                }));
    }

    /** A login that passed the password step and now waits for an authenticator code. */
    private record PendingTwoFactor(Object connectionToken, Instant expiresAt) { }

    private static final java.time.Duration TWO_FACTOR_WINDOW = java.time.Duration.ofMinutes(5);
    private final java.util.concurrent.ConcurrentMap<UUID, PendingTwoFactor> pendingTwoFactor =
            new java.util.concurrent.ConcurrentHashMap<>();

    @Override
    public CompletableFuture<Void> executeTwoFactor(UUID playerUuid, String playerName, String[] args, String ipAddress) {
        TwoFactorService twoFactor = authService.getTwoFactorService();
        if (twoFactor == null) {
            return replyTo(playerUuid, "messages.two-factor-unavailable");
        }
        pendingTwoFactor.values().removeIf(pending -> pending.expiresAt().isBefore(Instant.now()));
        boolean authenticated = platform.getRestrictionAdapter().isAuthenticated(playerUuid);
        String first = args.length == 0 ? "" : args[0].toLowerCase(Locale.ROOT);
        byte[] ipHash = ipHashService.hashIp(ipAddress);

        if (!authenticated) {
            // Before login the only thing /2fa does is take the code of a login that passed its password.
            PendingTwoFactor pending = pendingTwoFactor.get(playerUuid);
            if (args.length != 1 || pending == null
                    || !Objects.equals(pending.connectionToken(), platform.currentConnectionToken(playerUuid))) {
                return replyTo(playerUuid, args.length == 0 ? "messages.two-factor-usage" : "messages.two-factor-nothing-to-verify");
            }
            Object connectionToken = pending.connectionToken();
            return twoFactor.verifyLogin(playerUuid, args[0], ipHash)
                    .thenAccept(outcome -> platform.runTaskForPlayer(playerUuid, () -> {
                        if (!Objects.equals(connectionToken, platform.currentConnectionToken(playerUuid))) return;
                        if (outcome.status() == TwoFactorService.Status.OK) {
                            pendingTwoFactor.remove(playerUuid);
                            platform.getRestrictionAdapter().setPlayerAuthenticated(playerUuid);
                            clearAuthenticationTimeout(playerUuid);
                            platform.sendMessage(playerUuid, localizationManager.getMessage("messages.login-success"));
                            if (outcome.newAddress()) {
                                platform.sendMessage(playerUuid, localizationManager.getMessage("messages.login-new-address"));
                            }
                        } else {
                            platform.sendMessage(playerUuid, localizationManager.getMessage(twoFactorKey(outcome.status())));
                        }
                    }))
                    .exceptionally(throwable -> twoFactorFailed(playerUuid, throwable));
        }

        CompletableFuture<TwoFactorService.Outcome> result;
        switch (first) {
            case "enable" -> result = twoFactor.beginSetup(playerUuid);
            case "confirm" -> result = args.length == 2 ? twoFactor.confirmSetup(playerUuid, args[1], ipHash) : null;
            case "disable" -> result = args.length == 2 ? twoFactor.disable(playerUuid, args[1], ipHash) : null;
            case "status", "" -> {
                return twoFactor.isEnabled(playerUuid)
                        .thenAccept(enabled -> platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                                localizationManager.getMessage(enabled
                                        ? "messages.two-factor-status-on" : "messages.two-factor-status-off"))))
                        .exceptionally(throwable -> twoFactorFailed(playerUuid, throwable));
            }
            default -> result = null;
        }
        if (result == null) {
            return replyTo(playerUuid, "messages.two-factor-usage");
        }
        return result.thenAccept(outcome -> platform.runTaskForPlayer(playerUuid, () -> {
                    if (outcome.status() != TwoFactorService.Status.OK) {
                        platform.sendMessage(playerUuid, localizationManager.getMessage(twoFactorKey(outcome.status())));
                    } else if ("enable".equals(first)) {
                        platform.sendMessage(playerUuid, localizationManager.getMessage("messages.two-factor-setup", "",
                                Map.of("secret", outcome.secret())));
                        String linkTemplate = localizationManager.getMessage("messages.two-factor-setup-link", "");
                        int uriIndex = linkTemplate.indexOf("{uri}");
                        if (uriIndex >= 0 && uriIndex + 5 == linkTemplate.length()) {
                            platform.sendCopyableMessage(playerUuid, linkTemplate.substring(0, uriIndex), outcome.uri());
                        } else {
                            platform.sendMessage(playerUuid, localizationManager.getMessage("messages.two-factor-setup-link", "",
                                    Map.of("uri", outcome.uri())));
                        }
                        platform.sendMessage(playerUuid, localizationManager.getMessage("messages.two-factor-setup-next"));
                    } else if ("confirm".equals(first)) {
                        platform.sendMessage(playerUuid, localizationManager.getMessage("messages.two-factor-enabled"));
                        platform.sendMessage(playerUuid, localizationManager.getMessage("messages.two-factor-backup-codes", "",
                                Map.of("codes", String.join("  ", outcome.backupCodes()))));
                    } else {
                        platform.sendMessage(playerUuid, localizationManager.getMessage("messages.two-factor-disabled"));
                    }
                }))
                .exceptionally(throwable -> twoFactorFailed(playerUuid, throwable));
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
        platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, localizationManager.getMessage(key)));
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
        platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid, localizationManager.getMessage("messages.error")));
        return null;
    }

    @Override
    public CompletableFuture<Void> executeSessions(UUID playerUuid, boolean revoke) {
        if (!platform.getRestrictionAdapter().isAuthenticated(playerUuid)) {
            platform.runTaskForPlayer(playerUuid, () -> platform.sendMessage(playerUuid,
                    localizationManager.getMessage("messages.must-auth", "&cYou are not authenticated!")));
            return CompletableFuture.completedFuture(null);
        }
        SessionService sessions = authService.getSessionService();
        CompletableFuture<String> message = revoke
                ? authService.revokeSavedSessions(playerUuid)
                        .thenApply(ignored -> localizationManager.getMessage("messages.sessions-revoked",
                                "&aAll saved sessions were ended. You stay logged in on this connection."))
                : sessions.countActiveSessions(playerUuid)
                        .thenApply(count -> localizationManager.getMessage("messages.sessions-count",
                                "&eActive saved sessions: &f{count}",
                                Map.of("count", String.valueOf(count))));
        return message
                .exceptionally(throwable -> {
                    logFailure("Sessions command", throwable);
                    return localizationManager.getMessage("messages.error");
                })
                .thenAccept(text -> platform.runTaskForPlayer(playerUuid,
                        () -> platform.sendMessage(playerUuid, text)));
    }

    @Override
    public void executeAuthStatus(UUID playerUuid) {
        AuthState state = platform.getRestrictionAdapter().getAuthState(playerUuid);
        String message = state == AuthState.AUTHENTICATED
                ? localizationManager.getMessage("messages.auth-status-authenticated",
                "&aAuthentication status: authenticated.")
                : localizationManager.getMessage("messages.auth-status-required",
                "&cAuthentication status: login required.");
        platform.sendMessage(playerUuid, message);
    }

    @Override
    public void revokeAuthentication(UUID playerUuid, String messageKey, String fallbackMessage) {
        if (playerUuid == null) return;
        platform.runTaskForPlayer(playerUuid, () -> {
            if (!platform.isPlayerOnline(playerUuid)) return;
            platform.getRestrictionAdapter().setPlayerUnauthenticated(playerUuid, null);
            if (authenticationTimeoutService != null) {
                // Keeps the deadline of a player who was still logging in; starts one otherwise.
                authenticationTimeoutService.ensureStarted(playerUuid);
            }
            platform.sendMessage(playerUuid, localizationManager.getMessage(messageKey, fallbackMessage));
        });
    }

    private void clearAuthenticationTimeout(UUID playerUuid) {
        if (authenticationTimeoutService != null) {
            authenticationTimeoutService.clear(playerUuid);
        }
    }
}
