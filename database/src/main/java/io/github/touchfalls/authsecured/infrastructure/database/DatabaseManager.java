package io.github.touchfalls.authsecured.infrastructure.database;

import org.sqlite.SQLiteDataSource;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.flywaydb.core.Flyway;

import javax.sql.DataSource;
import java.io.InputStream;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.Statement;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public final class DatabaseManager {

    private final PlatformLogger logger;
    private final String dbType;
    private HikariDataSource dataSource;
    private final ExecutorService dbExecutor;

    public DatabaseManager(PlatformLogger logger, String dbType, String host, int port, String database,
                           String username, String password, String sqlitePath, int poolSize) {
        this(logger, dbType, host, port, database, username, password, sqlitePath, poolSize, "prefer");
    }

    public DatabaseManager(PlatformLogger logger, String dbType, String host, int port, String database,
                           String username, String password, String sqlitePath, int poolSize,
                           String sslMode) {
        this.logger = logger;
        this.dbType = dbType.toLowerCase(Locale.ROOT);
        if (!isPostgres()) poolSize = Math.min(4, poolSize);
        AtomicInteger threadNumber = new AtomicInteger();
        // Not daemon threads: queued writes such as audit records still finish during shutdown.
        int workers = Math.max(2, poolSize);
        this.dbExecutor = new ThreadPoolExecutor(workers, workers, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(64 * workers), runnable ->
                new Thread(runnable, "authsecured-database-" + threadNumber.incrementAndGet()));
        initDataSource(host, port, database, username, password, sqlitePath, poolSize, sslMode);
    }

    private void initDataSource(String host, int port, String database, String username,
                                String password, String sqlitePath, int poolSize, String sslMode) {
        HikariConfig config = new HikariConfig();
        config.setMaximumPoolSize(poolSize);
        config.setPoolName("AuthSecured-DB-Pool");

        if ("postgresql".equals(dbType) || "postgres".equals(dbType)) {
            validatePostgresTarget(host, database);
            config.setJdbcUrl(String.format("jdbc:postgresql://%s:%d/%s", host, port, database));
            config.setUsername(username);
            config.setPassword(password);
            config.setDriverClassName("org.postgresql.Driver");
            config.addDataSourceProperty("sslmode", normalizeSslMode(sslMode));
        } else {
            // Keep the connection and native script executor in the same mod class loader.
            SQLiteDataSource sqlite = new SQLiteDataSource();
            sqlite.setUrl("jdbc:sqlite:" + sqlitePath);
            sqlite.setJournalMode("WAL");
            sqlite.setBusyTimeout(5000);
            sqlite.setTransactionMode("IMMEDIATE");
            sqlite.setSynchronous("NORMAL");
            config.setDataSource(sqlite);
            config.setConnectionInitSql("PRAGMA foreign_keys = ON");
            config.setConnectionTestQuery("SELECT 1");
        }

        this.dataSource = new HikariDataSource(config);
        try {
            runMigrations();
        } catch (RuntimeException exception) {
            // Nothing holds a reference to this half-constructed DatabaseManager once the
            // constructor throws, so without this the pool's connections stay open forever.
            dataSource.close();
            dbExecutor.shutdownNow();
            throw exception;
        }
    }

    static void validatePostgresTarget(String host, String database) {
        if (host == null || host.isBlank() || containsJdbcUrlDelimiter(host)) {
            throw new IllegalArgumentException("Invalid PostgreSQL host");
        }
        if (database == null || database.isBlank() || containsJdbcUrlDelimiter(database)) {
            throw new IllegalArgumentException("Invalid PostgreSQL database name");
        }
    }

    private static boolean containsJdbcUrlDelimiter(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isWhitespace(ch) || ch == '?' || ch == '&' || ch == '/'
                    || ch == '\\' || ch == '#' || ch == '@' || ch == ';') {
                return true;
            }
        }
        return false;
    }

    private String normalizeSslMode(String sslMode) {
        String normalized = sslMode == null ? "prefer" : sslMode.toLowerCase(Locale.ROOT);
        if (Set.of("disable", "allow", "prefer", "require", "verify-ca", "verify-full")
                .contains(normalized)) {
            return normalized;
        }
        logger.warning("Unsupported PostgreSQL ssl-mode '" + sslMode + "'; using prefer.");
        return "prefer";
    }

    public void runMigrations() {
        try {
            if ("postgresql".equals(dbType) || "postgres".equals(dbType)) {
                Flyway flyway = Flyway.configure(DatabaseManager.class.getClassLoader())
                        .dataSource(dataSource)
                        .locations("classpath:db/migration/postgresql")
                        .load();
                flyway.migrate();
                logger.info("PostgreSQL database migrations applied successfully via Flyway.");
            } else {
                try (Connection conn = dataSource.getConnection()) {
                    migrateSqlite(conn);
                    logger.info("SQLite database schema is at version 7.");
                }
            }
        } catch (Exception e) {
            logger.severe("Database migration failed. Connection details are hidden.");
            throw new RuntimeException("Failed to run database migrations", e);
        }
    }

    private void migrateSqlite(Connection connection) throws Exception {
        connection.setAutoCommit(false);
        try {
            try (Statement statement = connection.createStatement()) {
                statement.execute("CREATE TABLE IF NOT EXISTS authsecured_schema_version "
                        + "(id INTEGER PRIMARY KEY CHECK(id = 1), version INTEGER NOT NULL)");
            }
            int version = schemaVersion(connection);
            if (version == 0) {
                try (InputStream script = getClass().getResourceAsStream(
                        "/db/migration/V1__initial_sqlite_schema.sql")) {
                    if (script == null) throw new IllegalStateException("SQLite V1 migration is missing");
                    SqliteScriptExecutor.execute(connection,
                            new String(script.readAllBytes(), StandardCharsets.UTF_8));
                }
                setSchemaVersion(connection, 1);
                version = 1;
            }
            if (version == 1) {
                applyAccountSecurityColumnsSqlite(connection);
                setSchemaVersion(connection, 2);
                version = 2;
            }
            if (version == 2) {
                applyRegistrationIpHashColumnSqlite(connection);
                setSchemaVersion(connection, 3);
                version = 3;
            }
            if (version == 3) {
                if (!hasColumn(connection, "accounts", "last_login_ip_hash")) {
                    try (Statement statement = connection.createStatement()) {
                        statement.execute("ALTER TABLE accounts ADD COLUMN last_login_ip_hash BLOB NULL");
                    }
                }
                setSchemaVersion(connection, 4);
                version = 4;
            }
            if (version == 4) {
                for (String column : new String[]{"totp_secret BLOB NULL", "totp_enabled INTEGER NOT NULL DEFAULT 0",
                        "totp_last_step INTEGER NOT NULL DEFAULT 0", "totp_backup_codes TEXT NULL"}) {
                    if (!hasColumn(connection, "accounts", column.substring(0, column.indexOf(' ')))) {
                        try (Statement statement = connection.createStatement()) {
                            statement.execute("ALTER TABLE accounts ADD COLUMN " + column);
                        }
                    }
                }
                setSchemaVersion(connection, 5);
                version = 5;
            }
            if (version == 5) {
                if (!hasColumn(connection, "accounts", "last_failed_at_ms")) {
                    try (Statement statement = connection.createStatement()) {
                        statement.execute("ALTER TABLE accounts ADD COLUMN last_failed_at_ms INTEGER");
                        statement.execute("UPDATE accounts SET last_failed_at_ms = unixepoch(updated_at) * 1000 "
                                + "WHERE failed_login_attempts > 0");
                    }
                }
                setSchemaVersion(connection, 6);
                version = 6;
            }
            if (version == 6) {
                try (Statement statement = connection.createStatement()) {
                    normalizeDates(statement, "accounts", "locked_until", "created_at", "updated_at",
                            "last_login_at", "password_changed_at", "temporary_password_expires_at");
                    normalizeDates(statement, "sessions", "created_at", "expires_at", "revoked_at");
                    normalizeDates(statement, "login_attempts", "created_at");
                    normalizeDates(statement, "security_events", "created_at");
                    statement.execute("DROP INDEX IF EXISTS idx_accounts_uuid");
                    statement.execute("DROP INDEX IF EXISTS idx_accounts_username_normalized");
                    statement.execute("CREATE INDEX IF NOT EXISTS idx_sessions_revoked ON sessions(revoked_at) "
                            + "WHERE revoked_at IS NOT NULL");
                }
                setSchemaVersion(connection, 7);
            } else if (version > 7) {
                throw new IllegalStateException("SQLite schema is newer than this AuthSecured version");
            }
            connection.commit();
        } catch (Exception exception) {
            connection.rollback();
            throw exception;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    private static void normalizeDates(Statement statement, String table, String... columns) throws SQLException {
        for (String column : columns) {
            statement.executeUpdate(("UPDATE %1$s SET %2$s = substr(%2$s,1,19) || '.' || "
                    + "substr(rtrim(substr(%2$s,21),'Z') || '000000000',1,9) || 'Z' "
                    + "WHERE length(%2$s) BETWEEN 20 AND 29 AND %2$s LIKE '____-__-__T__:__:__%%Z'")
                    .formatted(table, column));
        }
    }

    private static int schemaVersion(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT version FROM authsecured_schema_version")) {
            return rows.next() ? rows.getInt(1) : 0;
        }
    }

    private static void setSchemaVersion(Connection connection, int version) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "INSERT INTO authsecured_schema_version(id, version) VALUES (1, ?) "
                        + "ON CONFLICT(id) DO UPDATE SET version = excluded.version")) {
            statement.setInt(1, version);
            statement.executeUpdate();
        }
    }

    /** Adds columns introduced after the first public schema without breaking existing SQLite installs. */
    private void applyAccountSecurityColumnsSqlite(Connection connection) throws Exception {
        if (!hasColumn(connection, "accounts", "password_change_required")) {
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE accounts ADD COLUMN password_change_required INTEGER NOT NULL DEFAULT 0");
            }
        }
        if (!hasColumn(connection, "accounts", "temporary_password_expires_at")) {
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE accounts ADD COLUMN temporary_password_expires_at TEXT NULL");
            }
        }
    }

    /** Lets the per-IP registration cap survive disabled audit logging or audit retention. */
    private void applyRegistrationIpHashColumnSqlite(Connection connection) throws Exception {
        if (!hasColumn(connection, "accounts", "registration_ip_hash")) {
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE accounts ADD COLUMN registration_ip_hash BLOB NULL");
            }
        }
        // Best-effort backfill from existing audit history; rows with no matching event
        // (audit disabled, or purged by retention) stay NULL and no longer count toward
        // security.registration.max-accounts-per-ip until the account registers again.
        try (Statement statement = connection.createStatement()) {
            statement.execute(
                    "UPDATE accounts SET registration_ip_hash = ("
                            + "SELECT ip_hash FROM security_events "
                            + "WHERE security_events.account_id = accounts.id "
                            + "AND event_type = 'REGISTER_SUCCESS' AND ip_hash IS NOT NULL "
                            + "ORDER BY created_at ASC LIMIT 1) "
                            + "WHERE registration_ip_hash IS NULL");
        }
        try (Statement statement = connection.createStatement()) {
            statement.execute("CREATE INDEX IF NOT EXISTS idx_accounts_registration_ip_hash "
                    + "ON accounts(registration_ip_hash)");
        }
    }

    private static boolean hasColumn(Connection connection, String table, String column) throws Exception {
        DatabaseMetaData metadata = connection.getMetaData();
        try (var columns = metadata.getColumns(null, null, table, column)) {
            return columns.next();
        }
    }

    public DataSource getDataSource() {
        return dataSource;
    }

    public ExecutorService getDbExecutor() {
        return dbExecutor;
    }

    public boolean isPostgres() {
        return "postgresql".equals(dbType) || "postgres".equals(dbType);
    }

    public CompletableFuture<Boolean> ping() {
        return DatabaseTasks.supplyAsync(() -> {
            try (Connection connection = dataSource.getConnection();
                 Statement statement = connection.createStatement()) {
                statement.execute("SELECT 1");
                return true;
            } catch (Exception exception) {
                return false;
            }
        }, dbExecutor);
    }

    public String getDatabaseType() {
        return isPostgres() ? "postgresql" : "sqlite";
    }

    public int getActiveConnections() {
        return dataSource.getHikariPoolMXBean() == null ? -1
                : dataSource.getHikariPoolMXBean().getActiveConnections();
    }

    public int getIdleConnections() {
        return dataSource.getHikariPoolMXBean() == null ? -1
                : dataSource.getHikariPoolMXBean().getIdleConnections();
    }

    public void close() {
        if (dbExecutor != null && !dbExecutor.isShutdown()) {
            dbExecutor.shutdown();
            try {
                // Queued writes such as audit records need the pool, so it closes only after them.
                if (!dbExecutor.awaitTermination(5, TimeUnit.SECONDS)) {
                    logger.warning("Database writes still pending after 5 seconds were dropped at shutdown.");
                    dbExecutor.shutdownNow();
                }
            } catch (InterruptedException e) {
                dbExecutor.shutdownNow();
                Thread.currentThread().interrupt();
            }
        }
        if (dataSource != null && !dataSource.isClosed()) {
            dataSource.close();
        }
    }
}
