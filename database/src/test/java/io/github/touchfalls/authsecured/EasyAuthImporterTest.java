package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseManager;
import io.github.touchfalls.authsecured.infrastructure.database.EasyAuthImporter;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseAccountRepository;
import io.github.touchfalls.authsecured.infrastructure.security.Argon2PasswordHasher;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class EasyAuthImporterTest {

    private DatabaseManager databaseManager;
    private DatabaseAccountRepository repository;
    private static final PlatformLogger LOGGER = new PlatformLogger() {
        @Override public void info(String message) { }
        @Override public void warning(String message) { }
        @Override public void severe(String message) { }
    };

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        databaseManager = new DatabaseManager(LOGGER, "sqlite", "", 0, "", "", "",
                tempDir.resolve("auth.db").toString(), 2);
        repository = new DatabaseAccountRepository(databaseManager);
    }

    @AfterEach
    void tearDown() {
        if (databaseManager != null) databaseManager.close();
    }

    @Test
    void importsArgon2AndBcryptAccountsSkipsExistingAndInvalidRows(@TempDir Path tempDir) throws Exception {
        Argon2PasswordHasher hasher = new Argon2PasswordHasher(1024, 1, 1, 16, 8);
        String argonHash = hasher.hash("StevePass42".toCharArray());
        String bcryptHash = OpenBSDBCrypt.generate("2b", "AlexPass99".toCharArray(), new byte[16], 4);
        UUID steveUuid = UUID.randomUUID();
        UUID existingUuid = UUID.randomUUID();

        repository.save(Account.createNew(existingUuid, "Existing", "existing", argonHash), null).join();

        Path easyAuthDb = tempDir.resolve("easyauth.db");
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + easyAuthDb);
             Statement stmt = connection.createStatement()) {
            stmt.execute("""
                    CREATE TABLE easyauth (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        username_lower TEXT NOT NULL,
                        uuid TEXT NULL,
                        last_ip TEXT NULL,
                        online_account TEXT NULL,
                        data TEXT NOT NULL
                    )""");
            try (PreparedStatement insert = connection.prepareStatement(
                    "INSERT INTO easyauth (username, username_lower, uuid, data) VALUES (?, ?, ?, ?)")) {
                // Valid Argon2id with explicit UUID
                insertRow(insert, "Steve", steveUuid.toString(),
                        "{\"password\":\"" + argonHash + "\",\"registration_date\":\"2026-01-10T12:00:00Z\"}");
                // Valid BCrypt with null UUID -> falls back to Minecraft offline UUID
                insertRow(insert, "Alex", null, "{\"password\":\"" + bcryptHash + "\"}");
                // Already exists in AuthSecured -> skipped without overwriting
                insertRow(insert, "Existing", existingUuid.toString(),
                        "{\"password\":\"" + bcryptHash + "\"}");
                // Blank password (unregistered / online-mode placeholder) -> skippedInvalid
                insertRow(insert, "NoPass", UUID.randomUUID().toString(), "{\"password\":\"\"}");
                insertRow(insert, "BadPrefix", null, "{\"password\":\"prefix" + argonHash + "\"}");
                // Unsupported hash -> skippedInvalid
                insertRow(insert, "BadHash", UUID.randomUUID().toString(), "{\"password\":\"plain-text\"}");
            }
        }

        EasyAuthImporter.Result result = EasyAuthImporter.importFromSqlite(easyAuthDb, repository).join();
        assertEquals(new EasyAuthImporter.Result(2, 1, 3), result);

        Account steve = repository.findByUuid(steveUuid).join().orElseThrow();
        assertTrue(hasher.verify("StevePass42".toCharArray(), steve.getPasswordHash()));

        UUID alexOfflineUuid = UUID.nameUUIDFromBytes("OfflinePlayer:Alex".getBytes(StandardCharsets.UTF_8));
        Account alex = repository.findByUuid(alexOfflineUuid).join().orElseThrow();
        assertTrue(hasher.verify("AlexPass99".toCharArray(), alex.getPasswordHash()));
        assertTrue(hasher.needsRehash(alex.getPasswordHash()));

        // Existing account kept its original hash.
        assertEquals(argonHash, repository.findByUuid(existingUuid).join().orElseThrow().getPasswordHash());
    }

    @Test
    void prefersForcedUuidOverUuidColumnAndSupportsCustomTableName(@TempDir Path tempDir) throws Exception {
        Argon2PasswordHasher hasher = new Argon2PasswordHasher(1024, 1, 1, 16, 8);
        String hash = hasher.hash("ForcedPass42".toCharArray());
        UUID originalUuid = UUID.randomUUID();
        UUID forcedUuid = UUID.randomUUID();

        Path easyAuthDb = tempDir.resolve("custom_easyauth.db");
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + easyAuthDb);
             Statement stmt = connection.createStatement()) {
            stmt.execute("CREATE TABLE custom_players (username TEXT UNIQUE NOT NULL, uuid TEXT NULL, data TEXT NOT NULL)");
            try (PreparedStatement insert = connection.prepareStatement(
                    "INSERT INTO custom_players (username, uuid, data) VALUES (?, ?, ?)")) {
                insert.setString(1, "ForcedPlayer");
                insert.setString(2, originalUuid.toString());
                insert.setString(3, "{\"password\":\"" + hash + "\",\"forced_uuid\":\"" + forcedUuid + "\"}");
                insert.executeUpdate();
            }
        }

        EasyAuthImporter.Result result = EasyAuthImporter.importFromSqlite(easyAuthDb, repository).join();
        assertEquals(new EasyAuthImporter.Result(1, 0, 0), result);
        assertTrue(repository.findByUuid(forcedUuid).join().isPresent());
        assertTrue(repository.findByUuid(originalUuid).join().isEmpty());
    }

    @Test
    void rejectsConcurrentImportOnSameRepository(@TempDir Path tempDir) throws Exception {
        Argon2PasswordHasher hasher = new Argon2PasswordHasher(1024, 1, 1, 16, 8);
        String hash = hasher.hash("Pass12345".toCharArray());
        Path easyAuthDb = tempDir.resolve("concurrent.db");
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + easyAuthDb);
             Statement stmt = connection.createStatement()) {
            stmt.execute("CREATE TABLE easyauth (username TEXT UNIQUE NOT NULL, data TEXT NOT NULL)");
            stmt.execute("INSERT INTO easyauth (username, data) VALUES ('First', '{\"password\":\"" + hash + "\"}')");
        }

        var saveStarted = new java.util.concurrent.CountDownLatch(1);
        var releaseSave = new java.util.concurrent.CompletableFuture<Account>();
        io.github.touchfalls.authsecured.ports.AccountRepository blockingRepo =
                org.mockito.Mockito.mock(io.github.touchfalls.authsecured.ports.AccountRepository.class);
        org.mockito.Mockito.when(blockingRepo.save(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.isNull()))
                .thenAnswer(inv -> {
                    saveStarted.countDown();
                    return releaseSave;
                });

        var first = EasyAuthImporter.importFromSqlite(easyAuthDb, blockingRepo);
        assertTrue(saveStarted.await(5, java.util.concurrent.TimeUnit.SECONDS));
        var second = EasyAuthImporter.importFromSqlite(easyAuthDb, blockingRepo);
        assertTrue(second.isCompletedExceptionally());

        releaseSave.complete(Account.createNew(UUID.randomUUID(), "First", "first", hash));
        assertEquals(new EasyAuthImporter.Result(1, 0, 0), first.join());
    }

    @Test
    void rejectsOversizedFileWildcardTableCollisionAndPostgresUrlInjection(@TempDir Path tempDir) throws Exception {
        Path oversized = tempDir.resolve("huge.db");
        try (var raf = new java.io.RandomAccessFile(oversized.toFile(), "rw")) {
            raf.setLength(EasyAuthImporter.MAX_IMPORT_BYTES + 1);
        }
        assertTrue(EasyAuthImporter.importFromSqlite(oversized, repository).isCompletedExceptionally());

        Argon2PasswordHasher hasher = new Argon2PasswordHasher(1024, 1, 1, 16, 8);
        String hash = hasher.hash("WildcardPass42".toCharArray());
        String oneGibHash = hash.replace("m=1024", "m=1048576");
        Path wildcardDb = tempDir.resolve("wildcard.db");
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + wildcardDb);
             Statement stmt = connection.createStatement()) {
            stmt.execute("CREATE TABLE easyXauth (uuid TEXT NULL)");
            stmt.execute("CREATE TABLE easy_auth (username TEXT UNIQUE NOT NULL, data TEXT NOT NULL)");
            stmt.execute("INSERT INTO easy_auth (username, data) VALUES ('Underscore', '{\"password\":\"" + hash + "\"}')");
            stmt.execute("INSERT INTO easy_auth (username, data) VALUES ('TooBigCost', '{\"password\":\"" + oneGibHash + "\"}')");
        }
        assertEquals(new EasyAuthImporter.Result(1, 0, 1),
                EasyAuthImporter.importFromSqlite(wildcardDb, repository).join());

        assertThrows(IllegalArgumentException.class, () -> new DatabaseManager(
                LOGGER, "postgresql", "localhost", 5432, "authsecured?socketFactory=java.lang.String", "u", "p", "", 2));
        assertThrows(IllegalArgumentException.class, () -> new DatabaseManager(
                LOGGER, "postgresql", "evil.host/db?sslfactory=foo", 5432, "authsecured", "u", "p", "", 2));
    }

    private static void insertRow(PreparedStatement stmt, String username, String uuid, String data) throws Exception {
        stmt.setString(1, username);
        stmt.setString(2, username.toLowerCase());
        stmt.setString(3, uuid);
        stmt.setString(4, data);
        stmt.executeUpdate();
    }

    @Test
    void rejectsJdbcParametersAndStreamsLargeTables(@TempDir Path tempDir) throws Exception {
        Path unsafe = java.nio.file.Files.createFile(tempDir.resolve("source.db?mode=ro"));
        assertTrue(EasyAuthImporter.importFromSqlite(unsafe, repository).isCompletedExceptionally());
        Path source = tempDir.resolve("source.db");
        String hash = new Argon2PasswordHasher(1024, 1, 1, 16, 8).hash("SafeExample42".toCharArray());
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + source);
             Statement sql = conn.createStatement()) {
            sql.execute("CREATE TABLE easyauth(username TEXT, data TEXT)");
            sql.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 5001) "
                    + "INSERT INTO easyauth SELECT 'User' || i, '{\"password\":\"" + hash + "\"}' FROM n");
        }
        assertEquals(5001, EasyAuthImporter.importFromSqlite(source, repository).join().imported());
    }
}
