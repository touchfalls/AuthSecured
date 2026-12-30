package io.github.touchfalls.authsecured.infrastructure.database;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.domain.account.AccountStatus;
import io.github.touchfalls.authsecured.ports.AccountLimitExceededException;
import io.github.touchfalls.authsecured.ports.AccountRepository;
import io.github.touchfalls.authsecured.ports.DuplicateAccountException;

import javax.sql.DataSource;
import java.sql.*;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

public class DatabaseAccountRepository implements AccountRepository {

    private final DataSource dataSource;
    private final ExecutorService executor;

    private final boolean postgres;

    public DatabaseAccountRepository(DatabaseManager database) {
        this.dataSource = database.getDataSource();
        this.executor = database.getDbExecutor();
        this.postgres = database.isPostgres();
    }

    @Override
    public CompletableFuture<Optional<Account>> findByUuid(UUID uuid) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "SELECT id, uuid, username, username_normalized, password_hash, status, " +
                    "failed_login_attempts, locked_until, created_at, updated_at, last_login_at, " +
                    "password_changed_at, password_change_required, temporary_password_expires_at FROM accounts WHERE uuid = ?";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, postgres ? uuid : uuid.toString());
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(mapResultSetToAccount(rs));
                    }
                }
            } catch (SQLException e) {
                throw new RuntimeException("Error finding account by UUID", e);
            }
            return Optional.empty();
        }, executor);
    }

    @Override
    public CompletableFuture<Optional<Account>> findByUsernameNormalized(String usernameNormalized) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "SELECT id, uuid, username, username_normalized, password_hash, status, " +
                    "failed_login_attempts, locked_until, created_at, updated_at, last_login_at, " +
                    "password_changed_at, password_change_required, temporary_password_expires_at FROM accounts WHERE username_normalized = ?";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, usernameNormalized);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(mapResultSetToAccount(rs));
                    }
                }
            } catch (SQLException e) {
                throw new RuntimeException("Error finding account by normalized username", e);
            }
            return Optional.empty();
        }, executor);
    }

    @Override
    public CompletableFuture<Account> save(Account account, byte[] registrationIpHash, int maxAccountsPerIp) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "INSERT INTO accounts (uuid, username, username_normalized, password_hash, status, " +
                    "failed_login_attempts, locked_until, created_at, updated_at, last_login_at, password_changed_at, " +
                    "password_change_required, temporary_password_expires_at, registration_ip_hash) " +
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, postgres ? account.getUuid() : account.getUuid().toString());
                stmt.setString(2, account.getUsername());
                stmt.setString(3, account.getUsernameNormalized());
                stmt.setString(4, account.getPasswordHash());
                stmt.setString(5, account.getStatus().name());
                stmt.setInt(6, account.getFailedLoginAttempts());
                stmt.setObject(7, DatabaseTasks.timestamp(postgres, account.getLockedUntil()));
                stmt.setObject(8, DatabaseTasks.timestamp(postgres, account.getCreatedAt()));
                stmt.setObject(9, DatabaseTasks.timestamp(postgres, account.getUpdatedAt()));
                stmt.setObject(10, DatabaseTasks.timestamp(postgres, account.getLastLoginAt()));
                stmt.setObject(11, DatabaseTasks.timestamp(postgres, account.getPasswordChangedAt()));
                stmt.setBoolean(12, account.isPasswordChangeRequired());
                stmt.setObject(13, DatabaseTasks.timestamp(postgres, account.getTemporaryPasswordExpiresAt()));
                stmt.setBytes(14, registrationIpHash);

                return DatabaseTasks.transaction(conn, () -> {
                    if (postgres) lockIpHash(conn, registrationIpHash);
                    checkIpLimit(conn, registrationIpHash, maxAccountsPerIp);
                    try (ResultSet rs = stmt.executeQuery()) {
                        if (!rs.next()) throw new SQLException("Missing generated account id");
                        long generatedId = rs.getLong(1);
                        return new Account(generatedId, account.getUuid(), account.getUsername(),
                                account.getUsernameNormalized(), account.getPasswordHash(),
                                account.getStatus(), account.getFailedLoginAttempts(),
                                account.getLockedUntil(), account.getCreatedAt(),
                                account.getUpdatedAt(), account.getLastLoginAt(),
                                account.getPasswordChangedAt(), account.isPasswordChangeRequired(),
                                account.getTemporaryPasswordExpiresAt());
                    }
                });
            } catch (SQLException e) {
                if (isUniqueConstraintViolation(e)) {
                    throw new DuplicateAccountException("Account already exists", e);
                }
                throw new RuntimeException("Error saving account", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<PasswordUpdate> updatePasswordHash(Long accountId, String expectedHash, String newHash,
                                                                Instant now, Instant temporaryExpiry) {
        boolean recovery = temporaryExpiry != null;
        return DatabaseTasks.supplyAsync(() -> {
            try (Connection conn = dataSource.getConnection()) {
                return DatabaseTasks.transaction(conn, () -> {
                    boolean disabled = false;
                    if (recovery) {
                        try (PreparedStatement read = conn.prepareStatement(
                                "SELECT totp_enabled FROM accounts WHERE id = ?" + (postgres ? " FOR UPDATE" : ""))) {
                            read.setLong(1, accountId);
                            try (ResultSet rs = read.executeQuery()) {
                                disabled = rs.next() && rs.getBoolean(1);
                            }
                        }
                    }
                    String sql = "UPDATE accounts SET password_hash = ?, password_changed_at = ?, updated_at = ?, "
                            + "password_change_required = ?, temporary_password_expires_at = ?, "
                            + "failed_login_attempts = 0, last_failed_at_ms = NULL, status = 'ACTIVE', locked_until = NULL, "
                            + (recovery ? "totp_enabled = FALSE, totp_secret = NULL, totp_last_step = 0, totp_backup_codes = NULL "
                                        : "last_login_at = ? ")
                            + "WHERE id = ? AND password_hash = ?"
                            + (recovery ? "" : " AND (status = 'ACTIVE' OR (status = 'LOCKED' AND locked_until <= ?))"
                                    + " AND (NOT password_change_required OR temporary_password_expires_at > ?)");
                    try (PreparedStatement update = conn.prepareStatement(sql)) {
                        Object timestamp = DatabaseTasks.timestamp(postgres, now);
                        update.setString(1, newHash);
                        update.setObject(2, timestamp);
                        update.setObject(3, timestamp);
                        update.setBoolean(4, recovery);
                        update.setObject(5, DatabaseTasks.timestamp(postgres, temporaryExpiry));
                        int i = 6;
                        if (!recovery) update.setObject(i++, timestamp);
                        update.setLong(i++, accountId);
                        update.setString(i++, expectedHash);
                        if (!recovery) {
                            update.setObject(i++, timestamp);
                            update.setObject(i, timestamp);
                        }
                        if (update.executeUpdate() == 0) return new PasswordUpdate(false, false);
                    }
                    try (PreparedStatement revoke = conn.prepareStatement(
                            "UPDATE sessions SET revoked_at = " + (postgres ? "COALESCE(?, clock_timestamp())" : "?")
                                    + " WHERE account_id = ? AND revoked_at IS NULL")) {
                        revoke.setObject(1, postgres ? null : DatabaseTasks.timestamp(false, now));
                        revoke.setLong(2, accountId);
                        revoke.executeUpdate();
                    }
                    return new PasswordUpdate(true, disabled);
                });
            } catch (SQLException e) {
                throw new IllegalStateException("Error replacing account credentials", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Boolean> replacePasswordHash(Long accountId, String expectedHash, String newPasswordHash,
                                                          Instant now) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "UPDATE accounts SET password_hash = ?, updated_at = ? WHERE id = ? AND password_hash = ?";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, newPasswordHash);
                stmt.setObject(2, DatabaseTasks.timestamp(postgres, now));
                stmt.setLong(3, accountId);
                stmt.setString(4, expectedHash);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new RuntimeException("Error replacing password hash", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Boolean> unlock(Long accountId, Instant now) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "UPDATE accounts SET status = 'ACTIVE', locked_until = NULL, "
                    + "failed_login_attempts = 0, last_failed_at_ms = NULL, updated_at = ? WHERE id = ?";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, DatabaseTasks.timestamp(postgres, now));
                stmt.setLong(2, accountId);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new RuntimeException("Error unlocking account", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Integer> incrementFailedAttemptsAtomic(Long accountId, int maxAttempts,
                                                                     long lockSeconds, long windowSeconds, Instant now) {
        return DatabaseTasks.supplyAsync(() -> FailedAttempts.increment(dataSource, postgres, accountId,
                maxAttempts, lockSeconds, windowSeconds, now), executor);
    }

    @Override
    public CompletableFuture<Optional<byte[]>> exchangeLastLoginIpHash(Long accountId, byte[] ipHash) {
        return DatabaseTasks.supplyAsync(() -> {
            try (Connection conn = dataSource.getConnection()) {
                return DatabaseTasks.transaction(conn, () -> {
                    byte[] previous = null;
                    try (PreparedStatement select = conn.prepareStatement(
                            "SELECT last_login_ip_hash FROM accounts WHERE id = ?" + (postgres ? " FOR UPDATE" : ""))) {
                        select.setLong(1, accountId);
                        try (ResultSet rs = select.executeQuery()) {
                            if (rs.next()) previous = rs.getBytes(1);
                        }
                    }
                    try (PreparedStatement update = conn.prepareStatement(
                            "UPDATE accounts SET last_login_ip_hash = ? WHERE id = ?")) {
                        update.setBytes(1, ipHash);
                        update.setLong(2, accountId);
                        update.executeUpdate();
                    }
                    return Optional.ofNullable(previous);
                });
            } catch (SQLException e) {
                throw new RuntimeException("Error recording the last login address", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Boolean> resetFailedAttemptsAtomic(Long accountId, Instant passwordChangedAt, Instant now) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "UPDATE accounts SET failed_login_attempts = 0, last_failed_at_ms = NULL, locked_until = NULL, "
                    + "status = CASE WHEN status = 'LOCKED' THEN 'ACTIVE' ELSE status END, "
                    + "last_login_at = ?, updated_at = ? WHERE id = ? AND password_changed_at = ?"
                    + " AND (status = 'ACTIVE' OR (status = 'LOCKED' AND locked_until <= ?))";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, DatabaseTasks.timestamp(postgres, now));
                stmt.setObject(2, DatabaseTasks.timestamp(postgres, now));
                stmt.setLong(3, accountId);
                stmt.setObject(4, DatabaseTasks.timestamp(postgres, passwordChangedAt));
                stmt.setObject(5, DatabaseTasks.timestamp(postgres, now));
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new RuntimeException("Error atomically resetting failed attempts", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Boolean> delete(Long accountId) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "DELETE FROM accounts WHERE id = ?";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setLong(1, accountId);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new RuntimeException("Error deleting account", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Long> countAccountsByIpHash(byte[] ipHash) {
        if (ipHash == null || ipHash.length == 0) {
            return CompletableFuture.completedFuture(0L);
        }
        return DatabaseTasks.supplyAsync(() -> {
            // Counts the accounts table directly so the cap survives disabled audit
            // logging and audit retention, instead of depending on security_events rows.
            try (Connection conn = dataSource.getConnection()) {
                return countByIpHash(conn, ipHash);
            } catch (SQLException e) {
                // Fails open: save() repeats this check atomically and is the real guard.
                return 0L;
            }
        }, executor);
    }

    private Account mapResultSetToAccount(ResultSet rs) throws SQLException {
        Long id = rs.getLong("id");
        UUID uuid = UUID.fromString(rs.getString("uuid"));
        String username = rs.getString("username");
        String usernameNormalized = rs.getString("username_normalized");
        String passwordHash = rs.getString("password_hash");
        AccountStatus status = AccountStatus.valueOf(rs.getString("status"));
        int failedAttempts = rs.getInt("failed_login_attempts");
        Instant lockedUntil = readTime(rs, "locked_until");
        Instant createdAt = readTime(rs, "created_at");
        Instant updatedAt = readTime(rs, "updated_at");
        Instant lastLoginAt = readTime(rs, "last_login_at");
        Instant passwordChangedAt = readTime(rs, "password_changed_at");
        boolean passwordChangeRequired = rs.getBoolean("password_change_required");
        Instant temporaryPasswordExpiresAt = readTime(rs, "temporary_password_expires_at");

        return new Account(id, uuid, username, usernameNormalized, passwordHash, status,
                failedAttempts, lockedUntil, createdAt, updatedAt, lastLoginAt, passwordChangedAt,
                passwordChangeRequired, temporaryPasswordExpiresAt);
    }

    private Instant readTime(ResultSet rs, String column) throws SQLException {
        if (postgres) {
            Timestamp timestamp = rs.getTimestamp(column);
            return timestamp == null ? null : timestamp.toInstant();
        }
        String text = rs.getString(column);
        return text == null ? null : Instant.parse(text);
    }

    private static void lockIpHash(Connection conn, byte[] ipHash) throws SQLException {
        if (ipHash == null || ipHash.length == 0) return;
        try (PreparedStatement stmt = conn.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
            stmt.setLong(1, java.nio.ByteBuffer.wrap(java.util.Arrays.copyOf(ipHash, Long.BYTES)).getLong());
            stmt.executeQuery().close();
        }
    }

    private static long countByIpHash(Connection conn, byte[] ipHash) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(
                "SELECT COUNT(*) FROM accounts WHERE registration_ip_hash = ?")) {
            stmt.setBytes(1, ipHash);
            try (ResultSet rs = stmt.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 0L;
            }
        }
    }

    private static void checkIpLimit(Connection conn, byte[] ipHash, int maxAccountsPerIp) throws SQLException {
        if (ipHash != null && ipHash.length > 0 && countByIpHash(conn, ipHash) >= maxAccountsPerIp) {
            throw new AccountLimitExceededException("Registration IP already has the maximum number of accounts");
        }
    }

    private static boolean isUniqueConstraintViolation(SQLException exception) {
        SQLException current = exception;
        while (current != null) {
            if ("23505".equals(current.getSQLState()) || current.getErrorCode() == 19) return true;
            current = current.getNextException();
        }
        return false;
    }
}
