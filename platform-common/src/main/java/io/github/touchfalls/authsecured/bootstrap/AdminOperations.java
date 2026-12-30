package io.github.touchfalls.authsecured.bootstrap;

import static io.github.touchfalls.authsecured.application.SecurityService.quoteJson;
import io.github.touchfalls.authsecured.application.TwoFactorService;
import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.account.AccountStatus;
import io.github.touchfalls.authsecured.domain.auth.AuthState;
import io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset;
import io.github.touchfalls.authsecured.domain.security.AuditEntry;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.infrastructure.database.EasyAuthImporter;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Channel;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Status;
import io.github.touchfalls.authsecured.util.FailureDiagnostics;
import io.github.touchfalls.authsecured.util.UsernameNormalizer;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/** Shared implementation behind the Paper and Fabric administrative command adapters. */
public final class AdminOperations {

    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter
            .ofPattern("uuuu-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    private final DependencyContainer container;
    private final String locale;

    public AdminOperations(DependencyContainer container) {
        this(container, null);
    }

    public AdminOperations(DependencyContainer container, String locale) {
        this.container = container;
        this.locale = locale;
    }

    public AdminOperations forLocale(String locale) {
        return new AdminOperations(container, locale);
    }

    public long getSessionTimeoutSeconds() {
        return container.getSessionService().getTimeoutSeconds();
    }

    public void setSessionTimeoutSeconds(long seconds, UUID actor) {
        container.getSessionService().setTimeoutSeconds(seconds);
        auditAdmin(actor, "settimeout", seconds);
    }

    public boolean reload(UUID actor) {
        boolean reloaded = container.reloadConfig();
        auditAdmin(actor, "reload", reloaded);
        return reloaded;
    }

    private void auditAdmin(UUID actor, String operation, Object result) {
        String value = result instanceof Number || result instanceof Boolean
                ? result.toString() : quoteJson(String.valueOf(result));
        container.getSecurityService().logSecurityEvent(null, SecurityEventType.ADMIN_ACTION, null,
                "{\"actor\":" + quoteJson(actor == null ? "console" : actor.toString())
                        + ",\"operation\":" + quoteJson(operation)
                        + ",\"result\":" + value + "}");
    }

    public CompletableFuture<List<String>> status() {
        return container.getDatabaseManager().ping().thenApply(databaseUp -> {
            String disabled = message("messages.admin-state-disabled", "disabled");
            String databaseState = databaseUp
                    ? message("messages.admin-state-online", "online")
                    : message("messages.admin-state-unavailable", "unavailable");
            String backend = container.getRateLimitBackend();
            String localizedBackend = message("messages.admin-backend-" + backend.toLowerCase(Locale.ROOT), backend);
            String sessionSeconds = seconds(container.getSessionService().getTimeoutSeconds());
            String sessionsState = container.getSessionService().isEnabled()
                    ? message("messages.admin-state-sessions-enabled", "enabled")
                    : message("messages.admin-state-sessions-disabled", "disabled");
            String auditState = container.getSecurityService().isAuditEnabled()
                    ? message("messages.admin-state-audit-enabled", "enabled")
                    : message("messages.admin-state-audit-disabled", "disabled");
            String authTimeout = container.getAuthenticationTimeoutService().isEnabled()
                    ? seconds(container.getAuthenticationTimeoutService().getTimeoutSeconds()) : disabled;
            return List.of(
                    message("messages.admin-status-title", "&eAuthSecured status"),
                    message("messages.admin-status-database", "&7Database: {color}{type} {state}", Map.of(
                            "color", color(databaseUp),
                            "type", container.getDatabaseManager().getDatabaseType(),
                            "state", databaseState)),
                    message("messages.admin-status-database-pool",
                            "&7Database pool: &f{active} active, {idle} idle", Map.of(
                                    "active", Integer.toString(container.getDatabaseManager().getActiveConnections()),
                                    "idle", Integer.toString(container.getDatabaseManager().getIdleConnections()))),
                    message("messages.admin-status-rate-limit", "&7Rate limiting: &f{backend}",
                            Map.of("backend", localizedBackend)),
                    message("messages.admin-status-sessions", "&7Sessions: &f{state}, {timeout}", Map.of(
                            "state", sessionsState,
                            "timeout", sessionSeconds)),
                    message("messages.admin-status-auth-timeout", "&7Authentication timeout: &f{value}",
                            Map.of("value", authTimeout)),
                    message("messages.admin-status-audit", "&7Audit: &f{state}", Map.of(
                            "state", auditState))
            );
        });
    }

    public CompletableFuture<List<String>> doctor() {
        return container.getDatabaseManager().ping().thenApply(databaseUp -> {
            List<String> lines = new ArrayList<>();
            lines.add(message("messages.admin-doctor-title", "&eAuthSecured doctor"));
            boolean healthy = addCheck(lines, databaseUp,
                    message("messages.admin-doctor-database-ok", "Database connection"),
                    message("messages.admin-doctor-database-fail", "Database is unavailable"));
            String backend = container.getRateLimitBackend();
            boolean unavailable = "redis-unavailable".equals(backend);
            healthy &= addCheck(lines, !unavailable && !"memory-fallback".equals(backend),
                    message("messages.admin-doctor-redis-ok", "Rate-limit backend"),
                    unavailable ? message("messages.admin-backend-redis-unavailable", "Required Redis unavailable, logins blocked")
                            : message("messages.admin-doctor-redis-fail", "Redis is unavailable, limits are local only"));
            var active = container.startupSettings();
            if (!active.equals(DependencyContainer.StartupSettings.from(container.getConfigManager()))) {
                healthy &= addCheck(lines, false, "", message("messages.admin-doctor-restart",
                        "Database, Redis or password settings changed. Restart to apply them."));
            }
            // A file-generated secret is unique per server; a network sharing one database or
            // Redis instance needs the same AUTHSECURED_IP_SECRET on every server, or IP-bound
            // sessions, IP rate limits and the per-IP registration cap silently stop matching
            // across servers.
            boolean sharedBackend = active.redisEnabled()
                    || "postgresql".equals(container.getDatabaseManager().getDatabaseType());
            healthy &= addCheck(lines, container.isIpHashSecretFromEnvironment() || !sharedBackend,
                    message("messages.admin-doctor-ip-secret-ok", "IP hashing secret"),
                    message("messages.admin-doctor-ip-secret-fail",
                            "IP hashing secret comes from a per-server file, but a shared database or "
                                    + "Redis is enabled. Set the same AUTHSECURED_IP_SECRET on every server, or "
                                    + "sessions, IP limits and two-factor codes only work on the server that made them."));
            // Without IP binding a session is keyed only by UUID, which an offline-mode server
            // derives from the player name: anyone joining under that name inherits it.
            healthy &= addCheck(lines, !container.getSessionService().isEnabled()
                            || container.getSessionService().isVerifyIp()
                            || container.getPlatform().isOnlineMode(),
                    message("messages.admin-doctor-session-ip-ok", "Session IP binding"),
                    message("messages.admin-doctor-session-ip-fail",
                            "Sessions are not bound to the player's IP on an offline-mode server, so anyone "
                                    + "joining with the same name inherits them. Set session.verify-ip: true."));
            healthy &= addCheck(lines, meetsOwaspArgon2Minimum(active.memoryKib(), active.iterations()),
                    message("messages.admin-doctor-argon2-ok", "Password hashing cost"),
                    message("messages.admin-doctor-argon2-fail",
                            "Argon2 settings are below the OWASP minimum (for example 19456 KiB with 2 "
                                    + "iterations). Raise security.password.argon2 memory-kib or iterations."));
            if ("postgresql".equals(container.getDatabaseManager().getDatabaseType())) {
                String sslMode = active.sslMode();
                healthy &= addCheck(lines, isLoopbackHost(active.host())
                        || !Set.of("disable", "allow", "prefer").contains(sslMode),
                        message("messages.admin-doctor-database-tls-ok", "Database transport encryption"),
                        message("messages.admin-doctor-database-tls-fail",
                                "PostgreSQL on a remote host uses ssl-mode {mode}, which can send data "
                                        + "unencrypted. Use verify-full.", Map.of("mode", sslMode)));
            }
            // Behind a proxy that does not forward the player's IP, every player shares the proxy's
            // address: IP rate limits lock everyone together and IP-bound sessions mean nothing.
            healthy &= addCheck(lines, !playersShareOneLocalAddress(container.getPlatform().onlinePlayerAddresses()),
                    message("messages.admin-doctor-proxy-ip-ok", "Player IP addresses"),
                    message("messages.admin-doctor-proxy-ip-fail",
                            "Several players share one local address. If a proxy is in front of this server, "
                                    + "enable IP forwarding (Velocity modern forwarding or BungeeCord ip_forward), "
                                    + "or IP limits and sessions apply to all of them together."));
            WebhookSecurityNotifier notifier = container.getSecurityNotifier();
            for (Channel channel : Channel.values()) {
                Status status = notifier.status(channel);
                String detail = notificationMessage(channel, status, 0);
                healthy &= addCheck(lines, status == Status.DISABLED || status == Status.READY, detail, detail);
            }
            if (notifier.isEnabled() && notifier.status(Channel.DISCORD) == Status.DISABLED
                    && notifier.status(Channel.TELEGRAM) == Status.DISABLED) {
                healthy &= addCheck(lines, false, "", message("messages.admin-notifications-no-channels",
                        "Login alerts are enabled. Enable at least one notification channel."));
            }
            healthy &= addCheck(lines, container.getSecurityService().isAuditEnabled(),
                    message("messages.admin-doctor-audit-ok", "Audit logging"),
                    message("messages.admin-doctor-audit-fail", "Audit logging is disabled"));
            long failedWrites = container.getSecurityService().failedWrites();
            if (failedWrites > 0) {
                healthy &= addCheck(lines, false, "", message("messages.admin-doctor-audit-writes",
                        "Audit writes failed since startup: {count}", Map.of("count", Long.toString(failedWrites))));
            }
            lines.add(healthy
                    ? message("messages.admin-doctor-healthy", "&aDoctor found no critical problems.")
                    : message("messages.admin-doctor-problems", "&cDoctor found configuration problems."));
            return List.copyOf(lines);
        });
    }

    public CompletableFuture<List<String>> testNotifications(List<Channel> channels) {
        return container.getSecurityNotifier().test(channels).thenApply(results -> results.stream()
                .map(result -> notificationMessage(result.channel(), result.status(), result.httpStatus()))
                .toList());
    }

    public CompletableFuture<List<String>> importEasyAuth(String rawPath, boolean localConsole) {
        if (!localConsole) {
            return CompletableFuture.completedFuture(List.of(message("messages.admin-import-player-blocked",
                    "&cRun this command from the server console. In-game players cannot import files from disk.")));
        }
        if (rawPath == null || rawPath.isBlank()) {
            return CompletableFuture.completedFuture(List.of(message("messages.admin-import-usage",
                    "&e/authadmin import easyauth <sqlite-file>")));
        }
        java.nio.file.Path source;
        try {
            source = resolveImportPath(rawPath.strip());
        } catch (java.io.IOException | IllegalArgumentException invalid) {
            container.getPlatform().getLogger().warning("EasyAuth import failed ("
                    + FailureDiagnostics.causeTypes(invalid) + "). File details are hidden.");
            return CompletableFuture.completedFuture(List.of(message("messages.admin-import-failed",
                    "&cEasyAuth import failed. Check the file path and server log.")));
        }
        return EasyAuthImporter.importFromSqlite(source, container.getAccountRepository())
                .thenApply(result -> {
                    auditAdmin(null, "import_easyauth", result.imported());
                    return List.of(
                            message("messages.admin-import-complete",
                                    "&aEasyAuth import finished: &f{imported} imported&a, &e{existing} already existed&a, &7{invalid} skipped.",
                                    Map.of("imported", Integer.toString(result.imported()),
                                            "existing", Integer.toString(result.skippedExisting()),
                                            "invalid", Integer.toString(result.skippedInvalid()))),
                            message("messages.admin-import-next-counts",
                                    "&7- Check the counts above: skipped rows have no password (unregistered/online placeholders) or an unsupported hash format."),
                            message("messages.admin-import-next-identity",
                                    "&7- EasyAuth does not transfer TOTP or passkeys. Ask players to set up 2FA again and verify that their UUIDs match before removing EasyAuth."),
                            message("messages.admin-import-next-cleanup",
                                    "&7- Remove the old EasyAuth mod/plugin and archive or delete easyauth.db so only one auth system and hash copy remains on the server."),
                            message("messages.admin-import-next-doctor",
                                    "&7- Run /authadmin doctor to verify your configuration (especially behind Velocity)."));
                })
                .exceptionally(error -> {
                    container.getPlatform().getLogger().warning("EasyAuth import failed ("
                            + FailureDiagnostics.causeTypes(error) + "). File details are hidden.");
                    return List.of(message("messages.admin-import-failed",
                            "&cEasyAuth import failed. Check the file path and server log."));
                });
    }

    /** Resolves symlinks and rejects files outside the server working directory (or data folder). */
    private java.nio.file.Path resolveImportPath(String pathText) throws java.io.IOException {
        java.nio.file.Path serverRoot = java.nio.file.Path.of("").toRealPath();
        java.io.File folder = container.getPlatform().getDataFolder();
        java.nio.file.Path dataRoot = folder != null && java.nio.file.Files.exists(folder.toPath())
                ? folder.toPath().toRealPath() : null;
        java.nio.file.Path real = serverRoot.resolve(pathText).toRealPath();
        if (real.startsWith(serverRoot) || (dataRoot != null && real.startsWith(dataRoot))) {
            return real;
        }
        throw new IllegalArgumentException("Import path must stay inside the server directory");
    }

    private String notificationMessage(Channel channel, Status status, int httpStatus) {
        String fallback = switch (status) {
            case DISABLED -> "&7[{channel}] Disabled.";
            case MISSING -> "&c[{channel}] Missing configuration.";
            case INVALID -> "&c[{channel}] Invalid configuration.";
            case READY -> "&7[{channel}] Configured. Use /authadmin notifications test to verify delivery.";
            case SENT -> "&a[{channel}] Test message delivered.";
            case HTTP_ERROR -> "&c[{channel}] Delivery failed (HTTP {code}).";
            case API_ERROR -> "&c[{channel}] The API did not confirm delivery.";
            case CONNECTION_ERROR -> "&c[{channel}] Connection failed or timed out.";
            case RATE_LIMITED -> "&e[{channel}] Wait 10 seconds between test sends.";
        };
        return message("messages.admin-notifications-" + status.name().toLowerCase(Locale.ROOT).replace('_', '-'),
                fallback, Map.of("channel", channel.label(), "code", Integer.toString(httpStatus)));
    }

    public CompletableFuture<List<String>> audit(int limit, String username) {
        String normalized = username == null || username.isBlank()
                ? "" : UsernameNormalizer.normalize(username);
        return container.getSecurityService().findRecentAuditEntries(limit, normalized)
                .thenApply(entries -> formatAudit(entries, normalized));
    }

    public CompletableFuture<List<String>> info(String username) {
        if (username == null || username.isBlank()) {
            return CompletableFuture.completedFuture(List.of(message("messages.admin-player-usage",
                    "&cUsage: /authadmin {operation} <player>", Map.of("operation", "info"))));
        }
        String normalized = UsernameNormalizer.normalize(username);
        return container.getAccountRepository().findByUsernameNormalized(normalized)
                .thenCompose(optAccount -> {
                    if (optAccount.isEmpty()) {
                        return CompletableFuture.completedFuture(List.of(
                                message("messages.admin-account-not-found", "&cAccount not found.")));
                    }
                    Account account = optAccount.get();
                    CompletableFuture<Integer> sessionsFuture = container.getSessionService()
                            .countActiveSessions(account.getUuid());
                    TwoFactorService twoFactorService = container.getAuthService().getTwoFactorService();
                    CompletableFuture<TwoFactorService.StatusInfo> twoFactorFuture = twoFactorService != null
                            ? twoFactorService.getStatusByAccountId(account.getId())
                            : CompletableFuture.completedFuture(new TwoFactorService.StatusInfo(false, 0));
                    return sessionsFuture.thenCombine(twoFactorFuture,
                            (sessionCount, twoFactor) -> formatInfo(account, sessionCount, twoFactor));
                });
    }

    private List<String> formatInfo(Account account, int sessionCount, TwoFactorService.StatusInfo twoFactor) {
        // Read online/auth state from the concurrent restriction adapter, never touching the server's
        // non-thread-safe player map from the database worker thread.
        var adapter = container.getPlatform().getRestrictionAdapter();
        var onlineState = adapter != null ? adapter.findOnlineAuthState(account.getUuid()) : java.util.Optional.<AuthState>empty();
        String status;
        if (onlineState.isEmpty()) {
            status = message("messages.admin-info-status-offline", "offline");
        } else if (onlineState.get() == AuthState.AUTHENTICATED) {
            status = message("messages.admin-info-status-authenticated", "online (authenticated)");
        } else if (onlineState.get() == AuthState.PASSWORD_CHANGE_REQUIRED) {
            status = message("messages.admin-info-status-password-change", "online (password change required)");
        } else {
            status = message("messages.admin-info-status-unauthenticated", "online (not authenticated)");
        }

        Instant now = Instant.now();
        String lock;
        if (account.getStatus() == AccountStatus.SUSPENDED) {
            lock = message("messages.admin-info-lock-suspended", "suspended");
        } else if (account.getStatus() == AccountStatus.LOCKED && account.getLockedUntil() == null) {
            lock = message("messages.admin-info-lock-permanent", "permanent");
        } else if (account.getLockedUntil() != null && now.isBefore(account.getLockedUntil())) {
            lock = message("messages.admin-info-lock-until", "until {until}",
                    Map.of("until", TIME_FORMAT.format(account.getLockedUntil())));
        } else {
            lock = message("messages.admin-info-lock-none", "none");
        }

        String twoFactorState = twoFactor.enabled()
                ? message("messages.admin-info-two-factor-enabled", "enabled ({codes} backup codes)",
                        Map.of("codes", Integer.toString(twoFactor.backupCodesRemaining())))
                : message("messages.admin-info-two-factor-disabled", "disabled");
        String registered = TIME_FORMAT.format(account.getCreatedAt());
        String lastLogin = account.getLastLoginAt() != null
                ? TIME_FORMAT.format(account.getLastLoginAt())
                : message("messages.admin-info-never", "never");

        return List.of(
                message("messages.admin-info-title", "&eAccount info: &f{player}",
                        Map.of("player", account.getUsername())),
                message("messages.admin-info-status", "&7Status: &f{status}",
                        Map.of("status", status)),
                message("messages.admin-info-registered", "&7Registered: &f{date}",
                        Map.of("date", registered)),
                message("messages.admin-info-last-login", "&7Last login: &f{date}",
                        Map.of("date", lastLogin)),
                message("messages.admin-info-two-factor", "&72FA: &f{state}",
                        Map.of("state", twoFactorState)),
                message("messages.admin-info-sessions", "&7Active sessions: &f{count}",
                        Map.of("count", Integer.toString(sessionCount))),
                message("messages.admin-info-lock", "&7Lock: &f{state}",
                        Map.of("state", lock)),
                message("messages.admin-info-failed-attempts", "&7Failed login attempts: &f{count}",
                        Map.of("count", Integer.toString(account.getFailedLoginAttempts())))
        );
    }

    /** @param actor the administrator's UUID, or null for the console; recorded in the audit log */
    public CompletableFuture<Boolean> unlock(String username, UUID actor) {
        return container.getAuthService().unlockAccount(username, actor);
    }

    public CompletableFuture<TemporaryPasswordReset> issueTemporaryPassword(String username, UUID actor) {
        int length = container.getConfigManager().getInt(
                "admin.temporary-password.length", 18, 12, 64);
        long expiry = container.getConfigManager().getInt(
                "admin.temporary-password.expires-seconds", 900, 60, 86_400);
        return container.getAuthService().issueTemporaryPassword(username, length, expiry, actor,
                uuid -> container.getCommandExecutor().revokeAuthentication(uuid,
                        "messages.admin-password-reset-notice",
                        "&cAn administrator reset your password. Log in with the temporary password you were given."));
    }

    public CompletableFuture<Boolean> isTemporaryPasswordCurrent(TemporaryPasswordReset reset) {
        return CompletableFuture.completedFuture(reset).thenCompose(container.getAuthService()::isTemporaryPasswordCurrent);
    }

    public boolean isTemporaryPasswordLocallyCurrent(TemporaryPasswordReset reset) {
        return container.getAuthService().isTemporaryPasswordLocallyCurrent(reset);
    }

    public CompletableFuture<Boolean> unregister(String username, UUID actor) {
        return container.getAuthService().unregisterAccount(username, actor,
                uuid -> container.getCommandExecutor().revokeAuthentication(uuid,
                        "messages.admin-unregistered-notice",
                        "&cAn administrator deleted your account. Register again to continue."))
                .thenApply(Optional::isPresent);
    }

    private List<String> formatAudit(List<AuditEntry> entries, String normalizedUsername) {
        List<String> lines = new ArrayList<>();
        lines.add(normalizedUsername.isBlank()
                ? message("messages.admin-audit-title", "&eRecent AuthSecured audit entries")
                : message("messages.admin-audit-title-player", "&eRecent audit entries for {player}",
                Map.of("player", normalizedUsername)));
        if (entries.isEmpty()) {
            lines.add(message("messages.admin-audit-empty", "&7No matching entries."));
            return List.copyOf(lines);
        }
        for (AuditEntry entry : entries) {
            String username = entry.username() == null
                    ? message("messages.admin-audit-unknown-player", "unknown") : entry.username();
            String category = auditToken("category", entry.category());
            String detail = auditToken("event", entry.reason() != null ? entry.reason() : entry.event());
            String outcome = entry.successful() == null || "TWO_FACTOR_PENDING".equals(entry.reason()) ? "" : " " + (entry.successful()
                    ? message("messages.admin-audit-success", "success")
                    : message("messages.admin-audit-failure", "failure"));
            lines.add(message("messages.admin-audit-line",
                    "&7{time} &f{player} &8[{category}{outcome}] &7{detail}", Map.of(
                            "time", TIME_FORMAT.format(entry.createdAt()),
                            "player", username,
                            "category", category,
                            "outcome", outcome,
                            "detail", detail)));
        }
        return List.copyOf(lines);
    }

    private boolean addCheck(List<String> lines, boolean healthy, String success, String failure) {
        lines.add(message(healthy ? "messages.admin-doctor-check-ok" : "messages.admin-doctor-check-fail",
                healthy ? "&a[OK] &7{message}" : "&c[FAIL] &7{message}",
                Map.of("message", healthy ? success : failure)));
        return healthy;
    }

    private String auditToken(String group, String value) {
        if (value == null || value.isBlank()) {
            return message("messages.admin-audit-unknown-event", "unknown");
        }
        String key = value.toLowerCase(Locale.ROOT).replace('_', '-');
        String fallback = value.toLowerCase(Locale.ROOT).replace('_', ' ');
        return message("messages.admin-audit-" + group + "-" + key, fallback);
    }

    private String seconds(long value) {
        return message("messages.admin-seconds", "{seconds} seconds",
                Map.of("seconds", Long.toString(value)));
    }

    private String message(String key, String fallback) {
        return locale == null
                ? container.getConfigManager().getMessage(key, fallback)
                : container.getConfigManager().getMessageForLocale(locale, key, fallback);
    }

    private String message(String key, String fallback, Map<String, String> placeholders) {
        return locale == null
                ? container.getConfigManager().getMessage(key, fallback, placeholders)
                : container.getConfigManager().getMessageForLocale(locale, key, fallback, placeholders);
    }

    /**
     * OWASP's minimum Argon2id configurations trade memory for iterations: 46 MiB with one
     * pass, 19 MiB with two, 12 MiB with three, 9 MiB with four or 7 MiB with five.
     */
    static boolean meetsOwaspArgon2Minimum(int memoryKib, int iterations) {
        return (memoryKib >= 47_104 && iterations >= 1)
                || (memoryKib >= 19_456 && iterations >= 2)
                || (memoryKib >= 12_288 && iterations >= 3)
                || (memoryKib >= 9_216 && iterations >= 4)
                || (memoryKib >= 7_168 && iterations >= 5);
    }

    /** True when at least two players are online and all of them have the same loopback or private address. */
    static boolean playersShareOneLocalAddress(java.util.Collection<String> addresses) {
        if (addresses == null || addresses.size() < 2) return false;
        java.util.Set<String> distinct = new java.util.HashSet<>(addresses);
        if (distinct.size() != 1) return false;
        String address = distinct.iterator().next();
        if (!address.matches("[0-9a-fA-F:.]+")) return false; // only literals, never a DNS lookup
        try {
            java.net.InetAddress inet = java.net.InetAddress.getByName(address);
            byte[] raw = inet.getAddress();
            boolean uniqueLocalV6 = raw.length == 16 && (raw[0] & 0xFE) == 0xFC;
            return inet.isLoopbackAddress() || inet.isSiteLocalAddress() || inet.isLinkLocalAddress() || uniqueLocalV6;
        } catch (java.net.UnknownHostException e) {
            return false;
        }
    }

    static boolean isLoopbackHost(String host) {
        if (host == null) return true;
        String normalized = host.strip().toLowerCase(Locale.ROOT);
        return normalized.equals("localhost") || normalized.equals("::1") || normalized.equals("[::1]")
                || normalized.matches("127(\\.\\d{1,3}){3}");
    }

    private static String color(boolean healthy) {
        return healthy ? "§a" : "§c";
    }
}
