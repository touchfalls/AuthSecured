package io.github.touchfalls.authsecured.bootstrap;

import io.github.touchfalls.authsecured.application.SecurityService;
import io.github.touchfalls.authsecured.application.SessionService;
import io.github.touchfalls.authsecured.infrastructure.config.ConfigManager;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseManager;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Channel;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Status;
import io.github.touchfalls.authsecured.ports.AuthPlatform;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.*;

class AdminOperationsDoctorTest {
    @TempDir Path directory;
    private String backend = "memory";
    private final WebhookSecurityNotifier disabledNotifier = new WebhookSecurityNotifier(
            false, false, false, "", false, "", "", 300, mock(PlatformLogger.class));

    @Test
    void fileBasedSecretWithSharedPostgresIsAnExplicitDoctorFailure() throws IOException {
        writeConfig("database:\n  type: postgresql\n");
        var lines = doctor("postgresql", false, true, true);
        assertTrue(lines.stream().anyMatch(line -> line.contains("[FAIL]")
                && line.contains("AUTHSECURED_IP_SECRET")));
    }

    @Test
    void fileBasedSecretWithSqliteAndNoRedisIsFine() {
        var lines = doctor("sqlite", false, true, true);
        assertTrue(lines.stream().noneMatch(line -> line.contains("[FAIL]")
                && line.contains("AUTHSECURED_IP_SECRET")));
    }

    @Test
    void sessionsWithoutIpBindingFailOnlyOnOfflineModeServers() {
        assertTrue(failed(doctor("sqlite", true, false, false), "session.verify-ip"));
        assertFalse(failed(doctor("sqlite", true, false, true), "session.verify-ip"));
        assertFalse(failed(doctor("sqlite", true, true, false), "session.verify-ip"));
    }

    @Test
    void weakArgon2SettingsFail() throws IOException {
        assertFalse(failed(doctor("sqlite", true, true, false), "OWASP"));

        writeConfig("security:\n  password:\n    argon2:\n      memory-kib: 16384\n      iterations: 2\n");
        assertTrue(failed(doctor("sqlite", true, true, false), "OWASP"));
    }

    @Test
    void owaspArgon2MinimumTradesMemoryForIterations() {
        assertTrue(AdminOperations.meetsOwaspArgon2Minimum(65_536, 3));
        assertTrue(AdminOperations.meetsOwaspArgon2Minimum(47_104, 1));
        assertTrue(AdminOperations.meetsOwaspArgon2Minimum(19_456, 2));
        assertTrue(AdminOperations.meetsOwaspArgon2Minimum(7_168, 5));
        assertFalse(AdminOperations.meetsOwaspArgon2Minimum(47_103, 1));
        assertFalse(AdminOperations.meetsOwaspArgon2Minimum(19_455, 2));
        assertFalse(AdminOperations.meetsOwaspArgon2Minimum(9_215, 4));
    }

    @Test
    void unencryptedPostgresFailsOnlyForRemoteHosts() throws IOException {
        String baseYaml = """
                database:
                  type: postgresql
                  postgresql:
                    host: db.example.com
                    ssl-mode: disable
                """;
        writeConfig(baseYaml);
        assertTrue(failed(doctor("postgresql", true, true, false), "verify-full"));

        writeConfig(baseYaml.replace("db.example.com", "127.0.0.1"));
        assertFalse(failed(doctor("postgresql", true, true, false), "verify-full"));

        writeConfig(baseYaml.replace("disable", "verify-full"));
        assertFalse(failed(doctor("postgresql", true, true, false), "verify-full"));
    }

    private List<String> doctor(String databaseType, boolean secretFromEnvironment,
                                boolean verifyIp, boolean onlineMode) {
        return operations(databaseType, secretFromEnvironment, verifyIp, onlineMode, disabledNotifier).doctor().join();
    }

    @Test
    void doctorSummaryIgnoresCustomMessageColors() throws IOException {
        Path lang = Files.createDirectories(directory.resolve("lang"));
        Files.writeString(lang.resolve("messages_en.yml"), """
                messages:
                  admin-doctor-check-fail: '[FAIL] {message}'
                  admin-doctor-problems: 'problems'
                  admin-doctor-healthy: 'healthy'
                """);
        assertEquals("problems", doctor("sqlite", true, false, false).getLast());
        Files.writeString(lang.resolve("messages_en.yml"), """
                messages:
                  admin-doctor-title: '&cDiagnostics'
                  admin-doctor-healthy: 'healthy'
                """);
        assertEquals("healthy", doctor("sqlite", true, true, false).getLast());
    }

    @Test
    void doctorReportsEachActiveChannelWithoutContactingProviders() {
        WebhookSecurityNotifier notifier = mock(WebhookSecurityNotifier.class);
        when(notifier.isEnabled()).thenReturn(true);
        when(notifier.status(Channel.DISCORD)).thenReturn(Status.READY);
        when(notifier.status(Channel.TELEGRAM)).thenReturn(Status.INVALID);
        var lines = operations("sqlite", true, true, true, notifier).doctor().join();
        assertTrue(lines.stream().anyMatch(line -> line.contains("[OK]") && line.contains("[Discord] Configured")));
        assertTrue(failed(lines, "[Telegram] Invalid configuration"));
        verify(notifier, never()).test(anyList());
    }

    @Test
    void testOutputContainsOnlyChannelStatusAndHttpCode() {
        WebhookSecurityNotifier notifier = mock(WebhookSecurityNotifier.class);
        when(notifier.test(List.of(Channel.TELEGRAM))).thenReturn(CompletableFuture.completedFuture(List.of(
                new WebhookSecurityNotifier.Result(Channel.TELEGRAM, Status.HTTP_ERROR, 403))));
        var lines = operations("sqlite", true, true, true, notifier).testNotifications(List.of(Channel.TELEGRAM)).join();
        assertEquals(List.of("§c[Telegram] Delivery failed (HTTP 403)."), lines);
    }

    private AdminOperations operations(String databaseType, boolean secretFromEnvironment, boolean verifyIp,
                                       boolean onlineMode, WebhookSecurityNotifier notifier) {
        return operations(loadConfig(), databaseType, secretFromEnvironment, verifyIp, onlineMode, notifier);
    }

    private AdminOperations operations(ConfigManager config, String databaseType, boolean secretFromEnvironment,
                                       boolean verifyIp, boolean onlineMode, WebhookSecurityNotifier notifier) {
        DependencyContainer container = mock(DependencyContainer.class);
        DatabaseManager database = mock(DatabaseManager.class);
        SecurityService security = mock(SecurityService.class);
        SessionService sessions = mock(SessionService.class);
        AuthPlatform platform = mock(AuthPlatform.class);
        when(container.getConfigManager()).thenReturn(config);
        when(container.startupSettings()).thenReturn(DependencyContainer.StartupSettings.from(config));
        when(container.getDatabaseManager()).thenReturn(database);
        when(container.getSecurityService()).thenReturn(security);
        when(container.getSecurityNotifier()).thenReturn(notifier);
        when(container.getSessionService()).thenReturn(sessions);
        when(container.getPlatform()).thenReturn(platform);
        when(container.getRateLimitBackend()).thenReturn(backend);
        when(database.ping()).thenReturn(CompletableFuture.completedFuture(true));
        when(database.getDatabaseType()).thenReturn(databaseType);
        when(security.isAuditEnabled()).thenReturn(true);
        when(sessions.isEnabled()).thenReturn(true);
        when(sessions.isVerifyIp()).thenReturn(verifyIp);
        when(platform.isOnlineMode()).thenReturn(onlineMode);
        when(container.isIpHashSecretFromEnvironment()).thenReturn(secretFromEnvironment);
        return new AdminOperations(container);
    }

    private ConfigManager loadConfig() {
        ConfigManager config = new ConfigManager(directory.toFile(), mock(PlatformLogger.class));
        assertTrue(config.loadConfigurations());
        return config;
    }

    private List<String> reload(ConfigManager config, AdminOperations operations, String yaml) throws IOException {
        writeConfig(yaml);
        assertTrue(config.loadConfigurations());
        return operations.doctor().join();
    }

    private void writeConfig(String yaml) throws IOException {
        Files.writeString(directory.resolve("config.yml"), yaml);
    }

    @Test
    void onlyNumericLoopbackAddressesCountAsLocal() {
        assertTrue(AdminOperations.isLoopbackHost("127.0.0.1"));
        assertTrue(AdminOperations.isLoopbackHost("localhost"));
        // A remote host name that merely starts with "127." must still get the TLS warning.
        assertFalse(AdminOperations.isLoopbackHost("127.db.example.com"));
    }

    private static boolean failed(List<String> lines, String text) {
        return lines.stream().anyMatch(line -> line.contains("[FAIL]") && line.contains(text));
    }

    @Test
    void sharedLocalAddressMeansAProxyWithoutIpForwarding() {
        assertTrue(AdminOperations.playersShareOneLocalAddress(java.util.List.of("127.0.0.1", "127.0.0.1")));
        assertTrue(AdminOperations.playersShareOneLocalAddress(java.util.List.of("10.0.0.5", "10.0.0.5", "10.0.0.5")));
        assertTrue(AdminOperations.playersShareOneLocalAddress(java.util.List.of("fd12::1", "fd12::1")));
        assertFalse(AdminOperations.playersShareOneLocalAddress(java.util.List.of("10.0.0.5")));
        assertFalse(AdminOperations.playersShareOneLocalAddress(java.util.List.of("10.0.0.5", "10.0.0.6")));
        assertFalse(AdminOperations.playersShareOneLocalAddress(java.util.List.of("203.0.113.9", "203.0.113.9")));
        assertFalse(AdminOperations.playersShareOneLocalAddress(java.util.List.of("example.com", "example.com")));
        assertFalse(AdminOperations.playersShareOneLocalAddress(java.util.List.of()));
    }

    @Test
    void requiredRedisOutageReportsBlockedLoginsInsteadOfLocalLimits() {
        backend = "redis-unavailable";
        var lines = doctor("sqlite", true, true, true);
        assertTrue(failed(lines, "logins blocked"), lines.toString());
        assertFalse(failed(lines, "local only"));
        backend = "memory-fallback";
        assertTrue(failed(doctor("sqlite", true, true, true), "local only"));
    }

    @Test
    void doctorWarnsAfterReloadWhenStartupDbRedisOrPasswordSettingsChangeWithoutLeakingSecrets() throws IOException {
        String baseYaml = """
                database:
                  type: postgresql
                  sqlite:
                    file: auth.db
                  postgresql:
                    host: localhost
                    port: 5432
                    database: authsecured
                    username: authsecured
                    password-env: InitialDbSecret!
                redis:
                  enabled: true
                  required: false
                  host: 127.0.0.1
                  port: 6379
                  uri-env: rediss://:InitialRedisSecret!@127.0.0.1:6379
                security:
                  password:
                    min-length: 8
                    max-length: 128
                    argon2:
                      memory-kib: 65536
                      iterations: 3
                      parallelism: 2
                      hash-length: 32
                      salt-length: 16
                """;
        writeConfig(baseYaml);
        ConfigManager config = loadConfig();
        backend = "redis";
        AdminOperations ops = operations(config, "postgresql", true, true, true, disabledNotifier);

        for (String mutated : List.of(
                baseYaml + "\nsession:\n  timeout-seconds: 900\n",
                baseYaml.replace("host: 127.0.0.1", "host: redis.internal"),
                baseYaml.replace("port: 6379", "port: 6380"),
                baseYaml.replace("auth.db", "other.db"),
                baseYaml.replace("type: postgresql", "type: postgres"))) {
            assertFalse(failed(reload(config, ops, mutated), "Restart"));
        }

        for (String mutated : List.of(
                baseYaml.replace("type: postgresql", "type: sqlite"),
                baseYaml.replace("port: 5432", "port: 5433"),
                baseYaml.replace("parallelism: 2", "parallelism: 4"),
                baseYaml.replace("hash-length: 32", "hash-length: 64"),
                baseYaml.replace("salt-length: 16", "salt-length: 32"),
                baseYaml.replace("min-length: 8", "min-length: 12"),
                baseYaml.replace("required: false", "required: true"),
                baseYaml.replace("InitialDbSecret!", "RotatedDbSecret999!"),
                baseYaml.replace("InitialRedisSecret!", "RotatedRedisSecret888!"))) {
            List<String> lines = reload(config, ops, mutated);
            assertTrue(failed(lines, "Restart"), "Expected restart warning for config change: " + lines);
            String joined = String.join("\n", lines);
            assertFalse(joined.contains("InitialDbSecret!"), joined);
            assertFalse(joined.contains("RotatedDbSecret999!"), joined);
            assertFalse(joined.contains("InitialRedisSecret!"), joined);
            assertFalse(joined.contains("RotatedRedisSecret888!"), joined);
        }
    }

    @Test
    void doctorIgnoresInactiveBackendSettingsWithSqliteAndMemoryRateLimits() throws IOException {
        String baseYaml = """
                database:
                  sqlite:
                    file: auth.db
                  postgresql:
                    pool-size: 10
                redis:
                  enabled: false
                """;
        writeConfig(baseYaml);
        ConfigManager config = loadConfig();
        var ops = operations(config, "sqlite", true, true, true, disabledNotifier);

        String inactiveSettings = """
                database:
                  sqlite:
                    file: auth.db
                  postgresql:
                    host: db.example.com
                    port: 5433
                    database: different_db
                    username: different_user
                    password-env: unused-db-secret
                    ssl-mode: verify-full
                    pool-size: 24
                redis:
                  enabled: false
                  required: true
                  host: redis.example.com
                  port: 6380
                  uri-env: rediss://:unused-redis-secret@redis.example.com
                """;
        List<String> lines = reload(config, ops, inactiveSettings);
        assertFalse(failed(lines, "Restart"), lines.toString());
        assertTrue(failed(reload(config, ops, baseYaml.replace("auth.db", "other.db")), "Restart"));
        assertTrue(failed(reload(config, ops, baseYaml.replace("pool-size: 10", "pool-size: 2")), "Restart"));
        assertTrue(failed(reload(config, ops, baseYaml.replace("enabled: false", "enabled: true")), "Restart"));
    }

    @Test
    void doctorTracksRedisHostAndPortWhenUriIsBlank() throws IOException {
        String baseYaml = """
                redis:
                  enabled: true
                  host: localhost
                  port: 6379
                  uri-env: '   '
                """;
        writeConfig(baseYaml);
        ConfigManager config = loadConfig();
        backend = "redis";
        var ops = operations(config, "sqlite", true, true, true, disabledNotifier);

        assertFalse(failed(reload(config, ops, baseYaml.replace("'   '", "''")), "Restart"));
        assertTrue(failed(reload(config, ops, baseYaml.replace("localhost", "127.0.0.1")), "Restart"));
        assertTrue(failed(reload(config, ops, baseYaml.replace("6379", "6380")), "Restart"));
    }
}
