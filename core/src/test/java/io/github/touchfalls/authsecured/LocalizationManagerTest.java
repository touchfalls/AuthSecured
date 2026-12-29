package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.infrastructure.config.LocalizationManager;
import io.github.touchfalls.authsecured.domain.security.SecurityEventType;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

class LocalizationManagerTest {

    private static final List<String> BUNDLED_LANGUAGES = List.of("en", "ru", "es", "it", "fr");
    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([a-z]+)}");

    @TempDir
    File tempFolder;

    private LocalizationManager localizationManager;
    private static final PlatformLogger LOGGER = new PlatformLogger() {
        @Override public void info(String message) {}
        @Override public void warning(String message) {}
        @Override public void severe(String message) {}
        @Override public void severe(String message, Throwable throwable) {}
    };

    @BeforeEach
    void setUp() {
        localizationManager = new LocalizationManager(tempFolder, "en", LOGGER);
    }

    @Test
    void testDefaultEnglishLocalization() {
        localizationManager.init("en");
        assertEquals("en", localizationManager.getCurrentLanguage());

        String loginPrompt = localizationManager.getMessage("messages.login-prompt", "Default Prompt");
        assertTrue(loginPrompt.contains("§"), "Color code should be translated to section symbol");
        assertTrue(loginPrompt.contains("/login"));
    }

    @Test
    void testRussianLocalization() {
        localizationManager.init("ru");
        assertEquals("ru", localizationManager.getCurrentLanguage());

        String loginPrompt = localizationManager.getMessage("messages.login-prompt", "Default");
        assertTrue(loginPrompt.contains("войдите"), "Russian translation should contain Russian text: " + loginPrompt);
        assertTrue(localizationManager.getMessage("messages.auth-status-authenticated", "Default")
                .contains("вы авторизованы"));
        assertTrue(localizationManager.getMessage("messages.auth-status-required", "Default")
                .contains("требуется вход"));
        assertTrue(localizationManager.getMessage("messages.admin-status-title", "Default")
                .contains("Состояние"));
    }

    @Test
    void testSpanishLocalization() {
        localizationManager.init("es");
        assertEquals("es", localizationManager.getCurrentLanguage());

        String loginPrompt = localizationManager.getMessage("messages.login-prompt", "Default");
        assertTrue(loginPrompt.contains("inicia"), "Spanish translation should contain Spanish text: " + loginPrompt);
    }

    @Test
    void testItalianLocalization() {
        localizationManager.init("it");
        assertEquals("it", localizationManager.getCurrentLanguage());

        String loginPrompt = localizationManager.getMessage("messages.login-prompt", "Default");
        assertTrue(loginPrompt.contains("login"), "Italian translation should contain Italian text: " + loginPrompt);
    }

    @Test
    void testFrenchLocalization() {
        localizationManager.init("fr");
        assertEquals("fr", localizationManager.getCurrentLanguage());

        String loginPrompt = localizationManager.getMessage("messages.login-prompt", "Default");
        assertTrue(loginPrompt.contains("connecter"), "French translation should contain French text: " + loginPrompt);
    }

    @Test
    void testFallbackToEnglish() {
        localizationManager.init("ru");
        String missingKey = localizationManager.getMessage("messages.nonexistent-key", "Fallback Default");
        assertEquals("Fallback Default", missingKey);
    }

    @Test
    void autoDetectsPlayerClientLocaleWithServerAndEnglishFallbacks() throws Exception {
        localizationManager.init("en", true);

        assertTrue(localizationManager.getMessageForLocale("ru_ru", "messages.login-success").contains("успешно"));
        assertTrue(localizationManager.getMessageForLocale("es_MX", "messages.login-success").contains("exitoso"));
        assertTrue(localizationManager.getMessageForLocale("fr-CA", "messages.login-success").contains("réussie"));
        assertTrue(localizationManager.getMessageForLocale("it_it", "messages.login-success").contains("successo"));
        assertTrue(localizationManager.getMessageForLocale("en_gb", "messages.login-success").contains("Successfully"));
        // Unsupported client language falls back to server language.
        assertTrue(localizationManager.getMessageForLocale("de_de", "messages.login-success").contains("Successfully"));
        // Console / missing locale uses server language.
        assertTrue(localizationManager.getMessageForLocale(null, "messages.login-success").contains("Successfully"));

        // Server default = ru, unsupported client (de_de) gets ru.
        localizationManager.init("ru", true);
        assertTrue(localizationManager.getMessageForLocale("de_de", "messages.login-success").contains("успешно"));
        assertTrue(localizationManager.getMessageForLocale("fr_fr", "messages.login-success").contains("réussie"));

        // Missing key in client language falls back to server language, then English.
        File frenchFile = new File(tempFolder, "lang/messages_fr.yml");
        Files.writeString(frenchFile.toPath(), "messages:\n  custom-only-en: ''\n");
        File russianFile = new File(tempFolder, "lang/messages_ru.yml");
        Files.writeString(russianFile.toPath(), "messages:\n  server-custom: '&eСерверная строка'\n");
        File englishFile = new File(tempFolder, "lang/messages_en.yml");
        Files.writeString(englishFile.toPath(), "messages:\n  english-custom: '&eEnglish fallback'\n");
        localizationManager.init("ru", true);
        assertTrue(localizationManager.getMessageForLocale("fr_fr", "messages.server-custom").contains("Серверная строка"));
        assertTrue(localizationManager.getMessageForLocale("fr_fr", "messages.english-custom").contains("English fallback"));

        // Disabling auto-detect forces server language for every client locale.
        localizationManager.init("ru", false);
        assertFalse(localizationManager.isAutoDetectLanguage());
        assertEquals("ru", localizationManager.resolveLanguage("en_us"));
        assertTrue(localizationManager.getMessageForLocale("en_us", "messages.login-success").contains("успешно"));
    }

    @Test
    void formatsDurationsInTheRequestedLocale() {
        localizationManager.init("en", true);
        assertEquals("45s", localizationManager.formatDuration("en_us", 45));
        assertEquals("12m 5s", localizationManager.formatDuration("en_us", 725));
        assertEquals("2h 30m", localizationManager.formatDuration("en_us", 9_000));
        assertEquals("1d 3h", localizationManager.formatDuration("en_us", 97_200));
        assertEquals("12м 5с", localizationManager.formatDuration("ru_ru", 725));
        assertEquals("1д 3ч", localizationManager.formatDuration("ru_ru", 97_200));
    }

    @Test
    void twoFactorSetupLinkPreservesQueryParametersInEveryLanguage() {
        String uri = "otpauth://totp/AuthSecured:Steve?secret=ABC&issuer=AuthSecured&algorithm=SHA1&digits=6&period=30";
        for (String language : BUNDLED_LANGUAGES) {
            localizationManager.init(language);
            String message = localizationManager.getMessage("messages.two-factor-setup-link", "", Map.of("uri", uri));
            assertTrue(message.contains("§f" + uri), language);
        }
    }

    @Test
    void testPlaceholderSubstitution() {
        localizationManager.init("en");
        String msg = localizationManager.getMessage("messages.login-usage", "&cUsage: /login <password>", Map.of("user", "Player1"));
        assertNotNull(msg);
    }

    @Test
    void missingKeysInExistingLanguageFileUseBundledTranslationForThatLanguage() throws Exception {
        File russianFile = new File(tempFolder, "lang/messages_ru.yml");
        Files.writeString(russianFile.toPath(), "messages:\n  login-prompt: '&eСтарый пользовательский перевод'\n");

        localizationManager.init("ru");

        assertTrue(localizationManager.getMessage("messages.login-prompt", "Default")
                .contains("Старый пользовательский перевод"));
        assertTrue(localizationManager.getMessage("messages.auth-status-authenticated", "Default")
                .contains("вы авторизованы"));
    }

    @Test
    void nonStringYamlValueFallsBackToBundledTranslation() throws Exception {
        File russianFile = new File(tempFolder, "lang/messages_ru.yml");
        // In YAML 1.1 (SnakeYAML), unquoted 'no' parses as Boolean.FALSE and 123 as Integer.
        Files.writeString(russianFile.toPath(),
                "messages:\n  admin-info-lock-none: no\n  login-success: 123\n");

        localizationManager.init("ru", true);

        assertEquals("нет", localizationManager.getMessageForLocale("ru_ru", "messages.admin-info-lock-none"));
        assertTrue(localizationManager.getMessageForLocale("ru_ru", "messages.login-success").contains("успешно"));
    }

    @Test
    void invalidExistingLanguageFileUsesBundledTranslationForThatLanguage() throws Exception {
        File russianFile = new File(tempFolder, "lang/messages_ru.yml");
        Files.writeString(russianFile.toPath(), "messages: [\n");

        localizationManager.init("ru");

        assertTrue(localizationManager.getMessage("messages.auth-status-required", "Default")
                .contains("требуется вход"));
    }

    @Test
    void allBundledLanguagesHaveTheSameKeysAndPlaceholders() {
        Map<String, String> english = loadBundledLanguage("en");
        assertFalse(english.isEmpty());

        for (String language : BUNDLED_LANGUAGES) {
            Map<String, String> translated = loadBundledLanguage(language);
            assertEquals(english.keySet(), translated.keySet(),
                    () -> "Localization keys differ for language " + language);
            translated.forEach((key, value) -> {
                assertFalse(value.isBlank(), () -> language + " has a blank value for " + key);
                assertEquals(placeholders(english.get(key)), placeholders(value),
                        () -> "Placeholders differ for " + language + " key " + key);
            });
        }
    }

    @Test
    void auditHasTranslationsForEveryGeneratedCategoryReasonAndSecurityEvent() {
        Map<String, String> english = loadBundledLanguage("en");
        List<String> requiredSuffixes = new java.util.ArrayList<>(List.of(
                "category-login", "category-security", "event-login-attempt",
                "event-ip-rate-limited", "event-account-rate-limited",
                "event-invalid-credentials", "event-account-locked",
                "event-temporary-password-expired", "event-invalid-password",
                "event-temporary-password-accepted", "event-success"));
        for (SecurityEventType eventType : SecurityEventType.values()) {
            requiredSuffixes.add("event-" + eventType.name().toLowerCase(java.util.Locale.ROOT)
                    .replace('_', '-'));
        }

        for (String suffix : requiredSuffixes) {
            assertTrue(english.containsKey("admin-audit-" + suffix),
                    () -> "Missing audit translation: admin-audit-" + suffix);
        }
    }

    private static Map<String, String> loadBundledLanguage(String language) {
        String resource = "lang/messages_" + language + ".yml";
        try (InputStream input = LocalizationManagerTest.class.getClassLoader().getResourceAsStream(resource)) {
            assertNotNull(input, "Missing bundled localization " + resource);
            Object loaded = new Yaml(new SafeConstructor(new LoaderOptions())).load(input);
            assertInstanceOf(Map.class, loaded, "Invalid YAML root in " + resource);
            Object messages = ((Map<?, ?>) loaded).get("messages");
            assertInstanceOf(Map.class, messages, "Missing messages map in " + resource);
            Map<String, String> result = new LinkedHashMap<>();
            ((Map<?, ?>) messages).forEach((key, value) -> {
                assertInstanceOf(String.class, key, "Non-string key in " + resource);
                assertInstanceOf(String.class, value, "Non-string value for " + key + " in " + resource);
                result.put((String) key, (String) value);
            });
            return result;
        } catch (java.io.IOException exception) {
            throw new AssertionError("Could not read " + resource, exception);
        }
    }

    private static Set<String> placeholders(String value) {
        java.util.HashSet<String> result = new java.util.HashSet<>();
        Matcher matcher = PLACEHOLDER.matcher(value);
        while (matcher.find()) result.add(matcher.group(1));
        return Set.copyOf(result);
    }
}
