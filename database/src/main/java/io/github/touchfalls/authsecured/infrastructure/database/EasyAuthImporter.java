package io.github.touchfalls.authsecured.infrastructure.database;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.account.AccountStatus;
import io.github.touchfalls.authsecured.infrastructure.security.Argon2PasswordHasher;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.DuplicateAccountException;
import io.github.touchfalls.authsecured.util.UsernameNormalizer;
import org.json.JSONException;
import org.json.JSONObject;
import org.sqlite.SQLiteConfig;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Imports accounts from an EasyAuth SQLite database (table {@code easyauth} or any table with
 * {@code username} and {@code data} JSON columns) into an {@link AccountRepository}.
 * Existing accounts are never overwritten.
 */
public final class EasyAuthImporter {

    public record Result(int imported, int skippedExisting, int skippedInvalid) { }

    private record ParsedBatch(List<Account> accounts, int skippedInvalid) { }

    public static final long MAX_IMPORT_BYTES = 256L * 1024 * 1024;
    private static final int MAX_IMPORT_ROWS = 500_000;
    private static final Set<AccountRepository> ACTIVE_IMPORTS = ConcurrentHashMap.newKeySet();

    private EasyAuthImporter() {}

    public static CompletableFuture<Result> importFromSqlite(Path sourceFile, AccountRepository target) {
        if (sourceFile == null || !Files.isRegularFile(sourceFile)) {
            return CompletableFuture.failedFuture(new IllegalArgumentException("EasyAuth database file not found"));
        }
        try {
            if (Files.size(sourceFile) > MAX_IMPORT_BYTES) {
                return CompletableFuture.failedFuture(new IllegalArgumentException("EasyAuth database file is too large"));
            }
        } catch (IOException e) {
            return CompletableFuture.failedFuture(e);
        }
        if (target == null) {
            return CompletableFuture.failedFuture(new IllegalArgumentException("Account repository is required"));
        }
        if (!ACTIVE_IMPORTS.add(target)) {
            return CompletableFuture.failedFuture(new IllegalStateException("EasyAuth import is already running"));
        }
        try {
            return CompletableFuture.supplyAsync(() -> readAccounts(sourceFile))
                    .thenCompose(batch -> saveSequentially(batch.accounts(), 0, 0, 0, batch.skippedInvalid(), target))
                    .whenComplete((result, error) -> ACTIVE_IMPORTS.remove(target));
        } catch (RuntimeException exception) {
            ACTIVE_IMPORTS.remove(target);
            throw exception;
        }
    }

    private static CompletableFuture<Result> saveSequentially(List<Account> accounts, int index,
                                                              int imported, int skippedExisting, int skippedInvalid,
                                                              AccountRepository target) {
        if (index >= accounts.size()) {
            return CompletableFuture.completedFuture(new Result(imported, skippedExisting, skippedInvalid));
        }
        return target.save(accounts.get(index), null).handle((saved, error) -> {
            if (error == null) {
                return saveSequentially(accounts, index + 1, imported + 1, skippedExisting, skippedInvalid, target);
            }
            if (hasCause(error, DuplicateAccountException.class)) {
                return saveSequentially(accounts, index + 1, imported, skippedExisting + 1, skippedInvalid, target);
            }
            return CompletableFuture.<Result>failedFuture(error);
        }).thenCompose(next -> next);
    }

    private static ParsedBatch readAccounts(Path sourceFile) {
        SQLiteConfig config = new SQLiteConfig();
        config.setReadOnly(true);
        try (Connection connection = DriverManager.getConnection(
                "jdbc:sqlite:" + sourceFile.toAbsolutePath(), config.toProperties())) {
            String table = findEasyAuthTable(connection);
            if (table == null) {
                throw new IllegalArgumentException("No EasyAuth table found in SQLite database");
            }
            boolean hasUuidColumn = hasColumn(connection, table, "uuid");
            String sql = "SELECT username, " + (hasUuidColumn ? "uuid, " : "NULL AS uuid, ")
                    + "data FROM \"" + table.replace("\"", "\"\"") + "\"";
            List<Account> accounts = new ArrayList<>();
            int skippedInvalid = 0;
            Instant now = Instant.now();
            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery(sql)) {
                while (rows.next()) {
                    if (accounts.size() + skippedInvalid >= MAX_IMPORT_ROWS) {
                        throw new IllegalArgumentException("EasyAuth database exceeds maximum row count");
                    }
                    Account parsed = parseRow(rows.getString("username"), rows.getString("uuid"),
                            rows.getString("data"), now);
                    if (parsed == null) skippedInvalid++;
                    else accounts.add(parsed);
                }
            }
            return new ParsedBatch(accounts, skippedInvalid);
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to read EasyAuth SQLite database", e);
        }
    }

    private static Account parseRow(String rawUsername, String rawUuid, String rawData, Instant now) {
        if (rawUsername == null || rawData == null) return null;
        String username = rawUsername.trim();
        if (!UsernameNormalizer.isValidUsername(username)) return null;
        JSONObject data;
        try {
            data = new JSONObject(rawData);
        } catch (JSONException ignored) {
            return null;
        }
        String password = data.optString("password", "").trim();
        if (!Argon2PasswordHasher.isSupportedImportHash(password)) return null;

        UUID uuid = parseUuid(data.optString("forced_uuid", null));
        if (uuid == null) uuid = parseUuid(rawUuid);
        if (uuid == null) uuid = parseUuid(data.optString("uuid", null));
        if (uuid == null) {
            uuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes(StandardCharsets.UTF_8));
        }

        Instant createdAt = parseInstant(data.optString("registration_date", null));
        if (createdAt == null) createdAt = now;
        Instant lastLoginAt = parseInstant(data.optString("last_authenticated_date", null));
        return new Account(null, uuid, username, UsernameNormalizer.normalize(username), password,
                AccountStatus.ACTIVE, 0, null, createdAt, now, lastLoginAt, createdAt, false, null);
    }

    private static String findEasyAuthTable(Connection connection) throws SQLException {
        List<String> tables = new ArrayList<>();
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")) {
            while (rows.next()) tables.add(rows.getString(1));
        }
        for (String name : tables) {
            if ("easyauth".equalsIgnoreCase(name) && hasColumn(connection, name, "username")
                    && hasColumn(connection, name, "data")) {
                return name;
            }
        }
        for (String name : tables) {
            if (hasColumn(connection, name, "username") && hasColumn(connection, name, "data")) {
                return name;
            }
        }
        return null;
    }

    private static boolean hasColumn(Connection connection, String table, String column) throws SQLException {
        String pragma = "PRAGMA table_info(\"" + table.replace("\"", "\"\"") + "\")";
        try (Statement statement = connection.createStatement();
             ResultSet columns = statement.executeQuery(pragma)) {
            while (columns.next()) {
                if (column.equalsIgnoreCase(columns.getString("name"))) return true;
            }
            return false;
        }
    }

    private static UUID parseUuid(String value) {
        if (value == null || value.isBlank()) return null;
        try {
            return UUID.fromString(value.trim());
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private static Instant parseInstant(String value) {
        if (value == null || value.isBlank()) return null;
        try {
            Instant parsed = ZonedDateTime.parse(value.trim()).toInstant();
            return parsed.isAfter(Instant.EPOCH) ? parsed : null;
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    private static boolean hasCause(Throwable error, Class<? extends Throwable> type) {
        for (Throwable current = error; current != null; current = current.getCause()) {
            if (type.isInstance(current)) return true;
        }
        return false;
    }
}
