package io.github.touchfalls.authsecured.bootstrap;

import io.github.touchfalls.authsecured.application.AuthService;
import io.github.touchfalls.authsecured.application.LoginService;
import io.github.touchfalls.authsecured.application.PasswordService;
import io.github.touchfalls.authsecured.application.TwoFactorService;
import io.github.touchfalls.authsecured.application.RateLimitService;
import io.github.touchfalls.authsecured.application.RegistrationService;
import io.github.touchfalls.authsecured.application.SecurityService;
import io.github.touchfalls.authsecured.application.SessionService;
import io.github.touchfalls.authsecured.application.UnifiedCommandServiceImpl;
import io.github.touchfalls.authsecured.application.AuthenticationTimeoutService;
import io.github.touchfalls.authsecured.infrastructure.config.ConfigManager;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseAuditRepository;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseManager;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseSessionRepository;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseTotpRepository;
import io.github.touchfalls.authsecured.infrastructure.security.TotpService;
import io.github.touchfalls.authsecured.ports.TotpRepository;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseAccountRepository;
import io.github.touchfalls.authsecured.infrastructure.redis.MemoryRateLimitStore;
import io.github.touchfalls.authsecured.infrastructure.redis.RedisRateLimitStore;
import io.github.touchfalls.authsecured.infrastructure.security.Argon2PasswordHasher;
import io.github.touchfalls.authsecured.infrastructure.security.IpHashService;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.AuditRepository;
import io.github.touchfalls.authsecured.ports.AuthPlatform;
import io.github.touchfalls.authsecured.ports.PasswordHasher;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.RateLimitStore;
import io.github.touchfalls.authsecured.ports.SessionRepository;
import io.github.touchfalls.authsecured.ports.UnifiedCommandExecutor;
import redis.clients.jedis.JedisPool;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Builds the platform-neutral authentication graph shared by Paper and Fabric.
 */
public final class DependencyContainer implements AutoCloseable {

    private final AuthPlatform platform;
    private JedisPool jedisPool;
    private ExecutorService redisExecutor;
    private ConfigManager configManager;
    private DatabaseManager databaseManager;
    private AccountRepository accountRepository;
    private IpHashService ipHashService;
    private PasswordService passwordService;
    private SessionService sessionService;
    private AuthService authService;
    private SecurityService securityService;
    private MaintenanceService maintenanceService;
    private AuthenticationTimeoutService authenticationTimeoutService;
    private UnifiedCommandServiceImpl commandExecutor;
    private WebhookSecurityNotifier securityNotifier;
    private String rateLimitBackend = "memory";
    private RedisRateLimitStore redisRateLimitStore;
    private boolean ipHashSecretFromEnvironment;
    private StartupSettings startupSettings;

    record StartupSettings(
            String database,
            String sqliteFile,
            String host,
            int port,
            String databaseName,
            String username,
            String passwordDigest,
            int poolSize,
            String sslMode,
            int memoryKib,
            int iterations,
            int parallelism,
            int hashLength,
            int saltLength,
            int minLength,
            int maxLength,
            String ipSecretDigest,
            boolean redisEnabled,
            boolean redisRequired,
            String redisHost,
            int redisPort,
            String redisUriDigest) {
        static StartupSettings from(ConfigManager config) {
            String databaseType = config.getString("database.type", "sqlite").toLowerCase(Locale.ROOT);
            boolean postgres = "postgresql".equals(databaseType) || "postgres".equals(databaseType);
            int poolSize = config.getInt("database.postgresql.pool-size", 10, 1, 64);
            boolean redisEnabled = config.getBoolean("redis.enabled", false);
            String redisUri = redisEnabled ? config.getString("redis.uri-env", "") : "";
            boolean redisUsesHost = redisEnabled && redisUri.isBlank();
            int minLength = config.getInt("security.password.min-length", 8, 8, 128);
            int maxLength = config.getInt("security.password.max-length", 128, minLength, 1024);
            return new StartupSettings(
                    postgres ? "postgresql" : "sqlite",
                    postgres ? "" : config.getString("database.sqlite.file", "auth.db"),
                    postgres ? config.getString("database.postgresql.host", "localhost") : null,
                    postgres ? config.getInt("database.postgresql.port", 5432, 1, 65535) : 0,
                    postgres ? config.getString("database.postgresql.database", "authsecured") : null,
                    postgres ? config.getString("database.postgresql.username", "authsecured") : null,
                    postgres ? digest(config.getString("database.postgresql.password-env", "")) : "",
                    postgres ? poolSize : Math.min(4, poolSize),
                    postgres ? config.getString("database.postgresql.ssl-mode",
                            config.getBoolean("database.postgresql.ssl", false) ? "require" : "prefer")
                            .toLowerCase(Locale.ROOT) : null,
                    config.getInt("security.password.argon2.memory-kib", 65536, 8192, 1_048_576),
                    config.getInt("security.password.argon2.iterations", 3, 1, 20),
                    config.getInt("security.password.argon2.parallelism", 2, 1, 16),
                    config.getInt("security.password.argon2.hash-length", 32, 16, 64),
                    config.getInt("security.password.argon2.salt-length", 16, 16, 64),
                    minLength,
                    maxLength,
                    digest(config.getString("security.ip-hashing.secret-env", "")),
                    redisEnabled,
                    redisEnabled && config.getBoolean("redis.required", false),
                    redisUsesHost ? config.getString("redis.host", "localhost") : null,
                    redisUsesHost ? config.getInt("redis.port", 6379, 1, 65535) : 0,
                    redisUri.isBlank() ? "" : digest(redisUri));
        }

        private static String digest(String value) {
            if (value == null || value.isEmpty()) return "";
            try {
                return HexFormat.of().formatHex(
                        MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
            } catch (NoSuchAlgorithmException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
    }

    StartupSettings startupSettings() { return startupSettings; }

    public DependencyContainer(AuthPlatform platform) {
        this.platform = platform;
    }

    public void init() {
        File dataFolder = platform.getDataFolder();
        PlatformLogger logger = platform.getLogger();

        this.configManager = new ConfigManager(dataFolder, logger);
        if (!this.configManager.loadConfigurations()) {
            throw new IllegalStateException("AuthSecured configuration is invalid");
        }

        IpSecretStore.Secret ipHashSecret = IpSecretStore.loadOrCreate(dataFolder,
                configManager.getString("security.ip-hashing.secret-env", ""), logger);
        this.ipHashSecretFromEnvironment = ipHashSecret.fromEnvironment();
        this.ipHashService = new IpHashService(ipHashSecret.value(), logger);

        startupSettings = StartupSettings.from(configManager);
        String dbType = startupSettings.database();
        String host = startupSettings.host();
        int port = startupSettings.port();
        String database = startupSettings.databaseName();
        String username = startupSettings.username();
        String password = configManager.getString("database.postgresql.password-env", "");
        String sslMode = startupSettings.sslMode();
        int poolSize = startupSettings.poolSize();
        String sqliteFile = new File(dataFolder, startupSettings.sqliteFile()).getAbsolutePath();

        this.databaseManager = new DatabaseManager(logger, dbType, host, port, database, username,
                password, sqliteFile, poolSize, sslMode);

        boolean postgres = databaseManager.isPostgres();
        this.accountRepository = new DatabaseAccountRepository(databaseManager);
        SessionRepository sessionRepository = new DatabaseSessionRepository(
                databaseManager.getDataSource(), databaseManager.getDbExecutor(), postgres);
        AuditRepository auditRepository = new DatabaseAuditRepository(
                databaseManager.getDataSource(), databaseManager.getDbExecutor(), postgres);

        PasswordHasher passwordHasher = new Argon2PasswordHasher(
                startupSettings.memoryKib(), startupSettings.iterations(),
                startupSettings.parallelism(), startupSettings.hashLength(), startupSettings.saltLength(), logger);

        RateLimitStore rateLimitStore = createRateLimitStore(logger);
        this.passwordService = new PasswordService(passwordHasher, startupSettings.minLength(), startupSettings.maxLength(), 4);

        int maxAccountAttempts = configManager.getInt(
                "security.rate-limit.login.per-account.max-attempts", 5, 1, 10_000);
        long accountWindowSeconds = configManager.getInt(
                "security.rate-limit.login.per-account.window-seconds", 600, 1, 86_400);
        long accountLockSeconds = configManager.getInt(
                "security.rate-limit.login.per-account.lock-seconds", 900, 1, 604_800);
        int maxIpAttempts = configManager.getInt(
                "security.rate-limit.login.per-ip.max-attempts", 20, 1, 100_000);
        long ipWindowSeconds = configManager.getInt(
                "security.rate-limit.login.per-ip.window-seconds", 600, 1, 86_400);
        long ipLockSeconds = configManager.getInt(
                "security.rate-limit.login.per-ip.lock-seconds", 1800, 1, 604_800);

        RateLimitService rateLimitService = new RateLimitService(
                rateLimitStore,
                maxAccountAttempts,
                accountWindowSeconds,
                accountLockSeconds,
                maxIpAttempts,
                ipWindowSeconds,
                ipLockSeconds,
                configManager.getInt("security.registration.max-accounts-per-ip", 3, 1, 1_000),
                configManager.getInt("security.registration.max-attempts-per-hour", 10, 1, 100_000));

        long sessionTimeoutSeconds = configManager.getInt(
                "session.timeout-seconds", 1800, 1, 2_592_000);
        this.sessionService = new SessionService(
                sessionRepository,
                configManager.getBoolean("session.enabled", true),
                configManager.getBoolean("session.persistent", true),
                sessionTimeoutSeconds,
                configManager.getBoolean("session.verify-ip", true));
        this.sessionService.setExtendWhileOnline(configManager.getBoolean("session.extend-while-online", false));

        this.securityService = new SecurityService(
                auditRepository, configManager.getBoolean("logging.audit.enabled", true), logger);
        this.securityNotifier = createSecurityNotifier(logger);
        LoginService loginService = new LoginService(
                accountRepository,
                passwordService,
                rateLimitService,
                sessionService,
                securityService,
                maxAccountAttempts,
                accountLockSeconds,
                securityNotifier, logger);

        RegistrationService registrationService = new RegistrationService(
                accountRepository, passwordService, rateLimitService, securityService, logger, loginService);
        this.authenticationTimeoutService = new AuthenticationTimeoutService(
                configManager.getBoolean("auth-timeout.enabled", true),
                configManager.getInt("auth-timeout.timeout-seconds", 60, 5, 3_600));

        this.authService = new AuthService(registrationService, loginService, passwordService,
                sessionService, securityService, accountRepository, logger);
        TotpRepository totpRepository = new DatabaseTotpRepository(
                databaseManager.getDataSource(), databaseManager.getDbExecutor(), postgres);
        TotpService totpService = new TotpService(
                ipHashService.deriveKey("totp-encryption"), ipHashService.deriveKey("totp-backup"));
        loginService.enableTwoFactor(totpRepository);
        authService.setTwoFactorService(new TwoFactorService(accountRepository, totpRepository, totpService,
                rateLimitService, securityService, loginService));
        this.commandExecutor = new UnifiedCommandServiceImpl(authService, platform,
                configManager.getLocalizationManager(), ipHashService, authenticationTimeoutService);
        this.maintenanceService = new MaintenanceService(sessionService, securityService, logger,
                configManager.getInt("logging.audit.cleanup-interval-seconds", 3_600, 60, 86_400),
                configManager.getInt("logging.audit.retention-days", 30, 1, 3_650),
                () -> platform.getRestrictionAdapter().getAuthenticatedPlayers(),
                postgres ? commandExecutor::revokeStaleConnection : null);
    }

    private RateLimitStore createRateLimitStore(PlatformLogger logger) {
        if (!startupSettings.redisEnabled()) {
            this.rateLimitBackend = "memory";
            return new MemoryRateLimitStore();
        }

        String redisUri = configManager.getString("redis.uri-env", "");
        String redisHost = startupSettings.redisHost();
        int redisPort = startupSettings.redisPort();
        boolean required = startupSettings.redisRequired();
        boolean uri = redisUri != null && !redisUri.isBlank();
        try {
            if (uri ? redisUri.startsWith("redis://") && !AdminOperations.isLoopbackHost(java.net.URI.create(redisUri).getHost())
                    : !AdminOperations.isLoopbackHost(redisHost)) {
                logger.warning("The Redis connection is not encrypted and leaves this machine. "
                        + "Use a rediss:// address in the redis.uri-env variable.");
            }
        } catch (IllegalArgumentException malformed) {
            // JedisPool reports a malformed address below.
        }
        try {
            this.jedisPool = uri
                    ? new JedisPool(redisUri)
                    : new JedisPool(redisHost, redisPort);
            this.rateLimitBackend = "redis";
            this.redisExecutor = new ThreadPoolExecutor(2, 2, 0, TimeUnit.MILLISECONDS,
                    new ArrayBlockingQueue<>(128), runnable -> {
                Thread thread = new Thread(runnable, "authsecured-redis");
                thread.setDaemon(true);
                return thread;
            });
            this.redisRateLimitStore = new RedisRateLimitStore(jedisPool, logger, redisExecutor, required);
            redisRateLimitStore.checkStartup();
            return redisRateLimitStore;
        } catch (RuntimeException exception) {
            if (jedisPool != null) {
                jedisPool.close();
                jedisPool = null;
            }
            if (required) {
                logger.severe("Required Redis is unavailable. AuthSecured initialization stopped. Connection details are hidden.");
                throw new IllegalStateException("Required Redis is unavailable");
            }
            logger.severe("Redis is unavailable; rate limits use local memory only. Connection details are hidden.");
            this.rateLimitBackend = "memory-fallback";
            return new MemoryRateLimitStore();
        }
    }

    private WebhookSecurityNotifier createSecurityNotifier(PlatformLogger logger) {
        return new WebhookSecurityNotifier(
                configManager.getBoolean("notifications.login-failures.enabled", false),
                configManager.getBoolean("notifications.new-address.enabled", false),
                configManager.getBoolean("notifications.discord.enabled", false),
                notificationSetting("notifications.discord.webhook-url"),
                configManager.getBoolean("notifications.telegram.enabled", false),
                notificationSetting("notifications.telegram.bot-token"),
                notificationSetting("notifications.telegram.chat-id"),
                configManager.getInt("notifications.login-failures.cooldown-seconds", 300, 10, 86_400),
                logger);
    }

    public boolean reloadConfig() {
        if (configManager != null) {
            if (!configManager.loadConfigurations()) return false;
            if (sessionService != null) {
                sessionService.setTimeoutSeconds(configManager.getInt(
                        "session.timeout-seconds", (int) sessionService.getTimeoutSeconds(), 1, 2_592_000));
                sessionService.setExtendWhileOnline(configManager.getBoolean(
                        "session.extend-while-online", sessionService.isExtendWhileOnline()));
            }
            if (authenticationTimeoutService != null) {
                authenticationTimeoutService.configure(
                        configManager.getBoolean("auth-timeout.enabled", authenticationTimeoutService.isEnabled()),
                        configManager.getInt("auth-timeout.timeout-seconds",
                                (int) authenticationTimeoutService.getTimeoutSeconds(), 5, 3_600));
            }
            if (maintenanceService != null) {
                maintenanceService.configure(
                        configManager.getInt("logging.audit.cleanup-interval-seconds", 3_600, 60, 86_400),
                        configManager.getInt("logging.audit.retention-days", 30, 1, 3_650));
            }
            return true;
        }
        return false;
    }

    @Override
    public void close() {
        if (maintenanceService != null) {
            maintenanceService.close();
        }
        if (passwordService != null) {
            passwordService.shutdown();
        }
        if (securityNotifier != null) {
            securityNotifier.close();
        }
        if (databaseManager != null) {
            databaseManager.close();
        }
        if (jedisPool != null && !jedisPool.isClosed()) {
            jedisPool.close();
        }
        if (redisExecutor != null) {
            redisExecutor.shutdownNow();
        }
    }

    public AuthPlatform getPlatform() {
        return platform;
    }

    public MaintenanceService getMaintenanceService() {
        return maintenanceService;
    }

    public ConfigManager getConfigManager() {
        return configManager;
    }

    public AuthService getAuthService() {
        return authService;
    }

    public UnifiedCommandExecutor getCommandExecutor() {
        return commandExecutor;
    }

    public IpHashService getIpHashService() {
        return ipHashService;
    }

    public SessionService getSessionService() {
        return sessionService;
    }

    public AuthenticationTimeoutService getAuthenticationTimeoutService() {
        return authenticationTimeoutService;
    }

    public SecurityService getSecurityService() {
        return securityService;
    }

    public WebhookSecurityNotifier getSecurityNotifier() {
        return securityNotifier;
    }

    public DatabaseManager getDatabaseManager() {
        return databaseManager;
    }

    public AccountRepository getAccountRepository() {
        return accountRepository;
    }

    public String getRateLimitBackend() {
        return redisRateLimitStore != null && redisRateLimitStore.isDegraded()
                ? (startupSettings.redisRequired() ? "redis-unavailable" : "memory-fallback") : rateLimitBackend;
    }

    public boolean isIpHashSecretFromEnvironment() {
        return ipHashSecretFromEnvironment;
    }

    private String notificationSetting(String path) {
        String direct = configManager.getString(path, "");
        return direct.isBlank() ? configManager.getString(path + "-env", "") : direct;
    }
}
