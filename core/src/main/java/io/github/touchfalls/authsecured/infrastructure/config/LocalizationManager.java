package io.github.touchfalls.authsecured.infrastructure.config;

import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class LocalizationManager {

    private static final List<String> SUPPORTED_LANGUAGES = List.of("en", "ru", "es", "it", "fr");
    private static final Set<String> SUPPORTED_LANGUAGE_SET = Set.copyOf(SUPPORTED_LANGUAGES);

    private record Snapshot(
            String defaultLanguage,
            boolean autoDetectLanguage,
            Map<String, Map<String, Object>> fileMessages,
            Map<String, Map<String, Object>> bundledMessages) {
    }

    private final File dataFolder;
    private final PlatformLogger logger;
    private volatile Snapshot snapshot = new Snapshot("en", true, Map.of(), Map.of());

    public LocalizationManager(File dataFolder, String langCode, PlatformLogger logger) {
        this.dataFolder = dataFolder;
        this.logger = logger;
        init(langCode, true);
    }

    public void init(String langCode) {
        init(langCode, snapshot.autoDetectLanguage());
    }

    public void init(String langCode, boolean autoDetectLanguage) {
        File langDir = new File(dataFolder, "lang");
        if (!langDir.exists()) {
            langDir.mkdirs();
        }

        for (String language : SUPPORTED_LANGUAGES) {
            saveDefaultIfNotExists("lang/messages_" + language + ".yml",
                    new File(langDir, "messages_" + language + ".yml"));
        }

        String defaultLanguage = (langCode != null && !langCode.isBlank())
                ? langCode.toLowerCase(Locale.ROOT) : "en";

        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        Map<String, Map<String, Object>> fileMessages = new LinkedHashMap<>();
        Map<String, Map<String, Object>> bundledMessages = new LinkedHashMap<>();

        for (String language : SUPPORTED_LANGUAGES) {
            bundledMessages.put(language, loadBundledMessages(yaml, "lang/messages_" + language + ".yml"));
            File file = new File(langDir, "messages_" + language + ".yml");
            if (language.equals(defaultLanguage) && !file.exists()) {
                file = new File(dataFolder, "messages.yml");
            }
            fileMessages.put(language, loadFileMessages(yaml, file, "en".equals(language)));
        }

        if (!SUPPORTED_LANGUAGE_SET.contains(defaultLanguage)) {
            bundledMessages.put(defaultLanguage, loadBundledMessages(yaml, "lang/messages_" + defaultLanguage + ".yml"));
            File file = new File(langDir, "messages_" + defaultLanguage + ".yml");
            if (!file.exists()) {
                file = new File(dataFolder, "messages.yml");
            }
            fileMessages.put(defaultLanguage, loadFileMessages(yaml, file, false));
        }

        this.snapshot = new Snapshot(
                defaultLanguage,
                autoDetectLanguage,
                Collections.unmodifiableMap(fileMessages),
                Collections.unmodifiableMap(bundledMessages));
    }

    public String getMessage(String path) {
        return getMessage(path, "");
    }

    public String getMessage(String path, String defaultValue) {
        return getMessage(path, defaultValue, null);
    }

    public String getMessage(String path, String defaultValue, Map<String, String> placeholders) {
        return getMessageForLocale(null, path, defaultValue, placeholders);
    }

    public String getMessageForLocale(String clientLocale, String path) {
        return getMessageForLocale(clientLocale, path, "", null);
    }

    public String getMessageForLocale(String clientLocale, String path, String defaultValue) {
        return getMessageForLocale(clientLocale, path, defaultValue, null);
    }

    public String getMessageForLocale(String clientLocale, String path, String defaultValue,
                                      Map<String, String> placeholders) {
        Snapshot current = this.snapshot;
        String target = resolveLanguage(current, clientLocale);
        Object val = lookupLanguage(current, target, path);
        if (val == null && !target.equals(current.defaultLanguage())) {
            val = lookupLanguage(current, current.defaultLanguage(), path);
        }
        if (val == null && !"en".equals(target) && !"en".equals(current.defaultLanguage())) {
            val = lookupLanguage(current, "en", path);
        }

        String rawStr = colorize(val instanceof String s ? s : defaultValue);

        if (placeholders != null && !placeholders.isEmpty()) {
            for (Map.Entry<String, String> entry : placeholders.entrySet()) {
                rawStr = rawStr.replace("{" + entry.getKey() + "}", entry.getValue());
            }
        }

        return rawStr;
    }

    public String resolveLanguage(String clientLocale) {
        return resolveLanguage(this.snapshot, clientLocale);
    }

    public String formatDuration(String clientLocale, long totalSeconds) {
        long clamped = Math.max(0L, totalSeconds);
        long days = clamped / 86_400L;
        long hours = (clamped % 86_400L) / 3_600L;
        long minutes = (clamped % 3_600L) / 60L;
        long seconds = clamped % 60L;
        if (days > 0) {
            return getMessageForLocale(clientLocale, "messages.duration-days", "{days}d {hours}h",
                    Map.of("days", Long.toString(days), "hours", Long.toString(hours)));
        }
        if (hours > 0) {
            return getMessageForLocale(clientLocale, "messages.duration-hours", "{hours}h {minutes}m",
                    Map.of("hours", Long.toString(hours), "minutes", Long.toString(minutes)));
        }
        if (minutes > 0) {
            return getMessageForLocale(clientLocale, "messages.duration-minutes", "{minutes}m {seconds}s",
                    Map.of("minutes", Long.toString(minutes), "seconds", Long.toString(seconds)));
        }
        return getMessageForLocale(clientLocale, "messages.duration-seconds", "{seconds}s",
                Map.of("seconds", Long.toString(seconds)));
    }

    private static String resolveLanguage(Snapshot current, String clientLocale) {
        if (!current.autoDetectLanguage() || clientLocale == null || clientLocale.isBlank()) {
            return current.defaultLanguage();
        }
        String normalized = clientLocale.strip().toLowerCase(Locale.ROOT);
        int separator = indexOfSeparator(normalized);
        String primary = separator < 0 ? normalized : normalized.substring(0, separator);
        return SUPPORTED_LANGUAGE_SET.contains(primary) ? primary : current.defaultLanguage();
    }

    private static int indexOfSeparator(String locale) {
        for (int i = 0; i < locale.length(); i++) {
            char c = locale.charAt(i);
            if (c == '_' || c == '-') return i;
        }
        return -1;
    }

    private Object lookupLanguage(Snapshot current, String language, String path) {
        Object val = getNestedValue(current.fileMessages().get(language), path);
        if (val == null) {
            val = getNestedValue(current.bundledMessages().get(language), path);
        }
        return val;
    }

    public String getCurrentLanguage() {
        return snapshot.defaultLanguage();
    }

    public boolean isAutoDetectLanguage() {
        return snapshot.autoDetectLanguage();
    }

    private Map<String, Object> loadFileMessages(Yaml yaml, File file, boolean severeOnFailure) {
        if (!file.exists()) {
            return Collections.emptyMap();
        }
        try (InputStream is = new FileInputStream(file)) {
            Object loaded = yaml.load(is);
            if (loaded instanceof Map<?, ?> map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> cast = (Map<String, Object>) map;
                return cast;
            }
            return Collections.emptyMap();
        } catch (Exception e) {
            if (severeOnFailure) {
                logger.severe("Failed to load default localization " + file.getName() + ".");
            } else {
                logger.warning("Failed to load localization " + file.getName()
                        + "; falling back to the bundled translation.");
            }
            return Collections.emptyMap();
        }
    }

    private String colorize(String message) {
        if (message == null) return "";
        return message.replace("&", "§");
    }

    private void saveDefaultIfNotExists(String resourcePath, File targetFile) {
        if (!targetFile.exists()) {
            try (InputStream in = getClass().getClassLoader().getResourceAsStream(resourcePath)) {
                if (in != null) {
                    Files.copy(in, targetFile.toPath());
                } else {
                    targetFile.createNewFile();
                }
            } catch (Exception e) {
                logger.warning("Could not extract localization resource: " + resourcePath);
            }
        }
    }

    private Map<String, Object> loadBundledMessages(Yaml yaml, String resourcePath) {
        try (InputStream input = getClass().getClassLoader().getResourceAsStream(resourcePath)) {
            if (input == null) return Collections.emptyMap();
            Map<String, Object> loaded = yaml.load(input);
            return loaded == null ? Collections.emptyMap() : loaded;
        } catch (Exception exception) {
            logger.warning("Could not load bundled localization resource: " + resourcePath);
            return Collections.emptyMap();
        }
    }

    private Object getNestedValue(Map<String, Object> map, String path) {
        if (map == null || path == null) return null;
        String[] parts = path.split("\\.");
        Map<String, Object> current = map;
        for (int i = 0; i < parts.length - 1; i++) {
            Object obj = current.get(parts[i]);
            if (obj instanceof Map<?, ?>) {
                @SuppressWarnings("unchecked")
                Map<String, Object> castMap = (Map<String, Object>) obj;
                current = castMap;
            } else {
                return null;
            }
        }
        return current.get(parts[parts.length - 1]);
    }
}
