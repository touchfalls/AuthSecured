package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.infrastructure.config.ConfigManager;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Files;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ConfigManagerTest {

    @TempDir
    File tempFolder;

    private ConfigManager configManager;
    private static final PlatformLogger DUMMY_LOGGER = new PlatformLogger() {
        @Override public void info(String message) {}
        @Override public void warning(String message) {}
        @Override public void severe(String message) {}
    };

    @BeforeEach
    void setUp() {
        configManager = new ConfigManager(tempFolder, DUMMY_LOGGER);
        configManager.loadConfigurations();
    }

    @Test
    @DisplayName("Verify config.yml creation and default value reading")
    void testConfigDefaults() {
        assertTrue(new File(tempFolder, "config.yml").exists());

        assertEquals("sqlite", configManager.getString("database.type", "sqlite"));
        assertEquals(65536, configManager.getInt("security.password.argon2.memory-kib", 65536));
        assertTrue(configManager.getBoolean("session.enabled", true));
        assertTrue(configManager.getBoolean("auth-timeout.enabled", false));
        assertEquals(60, configManager.getInt("auth-timeout.timeout-seconds", 0));
        assertEquals(18, configManager.getInt("admin.temporary-password.length", 0));
        assertFalse(configManager.getBoolean("notifications.login-failures.enabled", true));
        assertFalse(configManager.getBoolean("notifications.new-address.enabled", true));
        assertEquals(30, configManager.getInt("logging.audit.retention-days", 0));
        assertEquals(3600, configManager.getInt("logging.audit.cleanup-interval-seconds", 0));
        assertTrue(configManager.getBoolean("auto-detect-language", false));
        assertTrue(configManager.getLocalizationManager().isAutoDetectLanguage());

        List<String> allowedCommands = configManager.getStringList(
                "restrictions.allowed-commands", List.of("/fallback"));
        assertNotNull(allowedCommands);
        assertTrue(allowedCommands.contains("/login"));
    }

    @Test
    @DisplayName("Verify fallback values for missing config paths")
    void testMissingPathFallback() {
        assertEquals("default_val", configManager.getString("nonexistent.path", "default_val"));
        assertEquals(999, configManager.getInt("nonexistent.int", 999));
        assertFalse(configManager.getBoolean("nonexistent.bool", false));
    }

    @Test
    @DisplayName("Invalid numeric settings use safe bounded defaults")
    void testBoundedIntegerFallback() throws Exception {
        Files.writeString(new File(tempFolder, "config.yml").toPath(), "database:\n  port: 99999\n");
        configManager.loadConfigurations();

        assertEquals(5432, configManager.getInt("database.port", 5432, 1, 65535));
    }

    @Test
    @DisplayName("A broken reload keeps the last valid configuration")
    void testBrokenReloadKeepsLastValidSnapshot() throws Exception {
        File configFile = new File(tempFolder, "config.yml");
        Files.writeString(configFile.toPath(), "language: ru\nrestrictions:\n  freeze-player: false\n");
        configManager.loadConfigurations();
        assertFalse(configManager.getBoolean("restrictions.freeze-player", true));

        Files.writeString(configFile.toPath(), "language: [broken\n");
        configManager.loadConfigurations();

        assertFalse(configManager.getBoolean("restrictions.freeze-player", true));
        assertEquals("ru", configManager.getLocalizationManager().getCurrentLanguage());
    }

    @Test
    void notificationMigrationKeepsValidYamlReloadable() throws Exception {
        var config = tempFolder.toPath().resolve("config.yml");
        for (String yaml : List.of("{}", "{language: ru}", "language: ru\n...\n")) {
            Files.writeString(config, yaml);
            assertTrue(configManager.loadConfigurations(), yaml);
            assertEquals(yaml, Files.readString(config));
            assertTrue(configManager.loadConfigurations(), yaml);
            assertEquals(yaml, Files.readString(config));
            assertEquals(yaml.equals("{}") ? "en" : "ru", configManager.getLocalizationManager().getCurrentLanguage());
            assertFalse(configManager.getBoolean("notifications.login-failures.enabled", true));
        }
    }

    @Test
    void oldConfigReceivesDocumentedNotificationSettings() throws Exception {
        File configFile = new File(tempFolder, "config.yml");
        var existing = Files.writeString(tempFolder.toPath().resolve("config.yml.tmp"), "unrelated");
        Files.writeString(configFile.toPath(), "language: en\nsession:\n  timeout-seconds: 120\n");
        ConfigManager migrated = new ConfigManager(tempFolder, DUMMY_LOGGER);

        assertTrue(migrated.loadConfigurations());
        String text = Files.readString(configFile.toPath());
        assertTrue(text.contains("notifications:"));
        assertTrue(text.contains("webhook-url:"));
        assertTrue(text.contains("bot-token:"));
        assertTrue(text.contains("new-address:"));
        assertFalse(migrated.getBoolean("notifications.discord.enabled", true));
        assertTrue(migrated.loadConfigurations());
        assertEquals(120, migrated.getInt("session.timeout-seconds", 0));
        assertEquals(text, Files.readString(configFile.toPath()));
        assertEquals("unrelated", Files.readString(existing));
    }

    @Test
    void invalidValidatedReloadKeepsPreviousSnapshot() throws Exception {
        int original = configManager.getInt("session.timeout-seconds", 0);
        Files.writeString(new File(tempFolder, "config.yml").toPath(),
                "language: en\nsession:\n  timeout-seconds: 0\n");

        assertFalse(configManager.loadConfigurations());
        assertEquals(original, configManager.getInt("session.timeout-seconds", 0));
    }

    @Test
    void rejectsInvalidAuditRetention() throws Exception {
        Files.writeString(new File(tempFolder, "config.yml").toPath(),
                "logging:\n  audit:\n    retention-days: 0\n");
        assertFalse(configManager.loadConfigurations());
        assertEquals(30, configManager.getInt("logging.audit.retention-days", 0));
    }

    @Test
    void autoDetectLanguageCanBeDisabledAndValidated() throws Exception {
        File configFile = new File(tempFolder, "config.yml");
        Files.writeString(configFile.toPath(), "language: ru\nauto-detect-language: false\n");
        assertTrue(configManager.loadConfigurations());
        assertFalse(configManager.getLocalizationManager().isAutoDetectLanguage());

        Files.writeString(configFile.toPath(), "language: ru\nauto-detect-language: 'yes'\n");
        assertFalse(configManager.loadConfigurations());
        assertFalse(configManager.getLocalizationManager().isAutoDetectLanguage());
    }

    @Test
    void rejectsNonIntegerPermissionLevels() throws Exception {
        for (String level : List.of(".nan", ".inf", "0.5", "18446744073709551616")) {
            Files.writeString(tempFolder.toPath().resolve("config.yml"),
                    "admin:\n  fabric-permission-levels:\n    unregister: " + level);
            assertFalse(configManager.loadConfigurations(), level);
            assertTrue(configManager.getInt("admin.fabric-permission-levels.unregister", 4) > 0);
        }
    }
}
