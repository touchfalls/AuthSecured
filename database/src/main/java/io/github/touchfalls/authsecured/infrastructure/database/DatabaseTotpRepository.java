package io.github.touchfalls.authsecured.infrastructure.database;

import io.github.touchfalls.authsecured.ports.TotpRepository;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

public class DatabaseTotpRepository implements TotpRepository {

    private final DataSource dataSource;
    private final ExecutorService executor;
    private final boolean isPostgres;

    public DatabaseTotpRepository(DataSource dataSource, ExecutorService executor, boolean isPostgres) {
        this.dataSource = dataSource;
        this.executor = executor;
        this.isPostgres = isPostgres;
    }

    @Override
    public CompletableFuture<Optional<State>> find(Long accountId) {
        return DatabaseTasks.supplyAsync(() -> {
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(
                         "SELECT totp_secret, totp_enabled, totp_last_step, totp_backup_codes "
                                 + "FROM accounts WHERE id = ?")) {
                stmt.setLong(1, accountId);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (!rs.next() || rs.getBytes(1) == null) return Optional.<State>empty();
                    return Optional.of(new State(rs.getBytes(1), rs.getBoolean(2), rs.getLong(3),
                            split(rs.getString(4))));
                }
            } catch (SQLException e) {
                throw new RuntimeException("Error reading the authenticator state", e);
            }
        }, executor);
    }

    private static final String ACTIVE_CREDENTIALS =
            "password_changed_at = ? AND NOT password_change_required AND status <> 'SUSPENDED' "
                    + "AND NOT (status = 'LOCKED' AND locked_until IS NULL)";

    @Override
    public CompletableFuture<Boolean> savePending(Long accountId, byte[] expectedPreviousSecret,
                                                  byte[] encryptedSecret, Instant passwordChangedAt) {
        if (accountId == null || encryptedSecret == null || passwordChangedAt == null) {
            return CompletableFuture.completedFuture(false);
        }
        return DatabaseTasks.supplyAsync(() -> {
            Object changedAt = DatabaseTasks.timestamp(isPostgres, passwordChangedAt);
            if (expectedPreviousSecret == null) {
                return update(
                        "UPDATE accounts SET totp_secret = ?, totp_enabled = ?, totp_last_step = 0, totp_backup_codes = NULL "
                                + "WHERE id = ? AND totp_secret IS NULL AND totp_enabled = ? AND " + ACTIVE_CREDENTIALS,
                        encryptedSecret, false, accountId, false, changedAt) > 0;
            }
            return update(
                    "UPDATE accounts SET totp_secret = ?, totp_enabled = ?, totp_last_step = 0, totp_backup_codes = NULL "
                            + "WHERE id = ? AND totp_secret = ? AND totp_enabled = ? AND " + ACTIVE_CREDENTIALS,
                    encryptedSecret, false, accountId, expectedPreviousSecret, false, changedAt) > 0;
        }, executor);
    }

    @Override
    public CompletableFuture<Boolean> enable(Long accountId, byte[] expectedSecret, Instant passwordChangedAt,
                                             long usedStep, List<String> backupCodeHashes) {
        if (accountId == null || expectedSecret == null || passwordChangedAt == null) {
            return CompletableFuture.completedFuture(false);
        }
        return DatabaseTasks.supplyAsync(() -> update(
                "UPDATE accounts SET totp_enabled = ?, totp_last_step = ?, totp_backup_codes = ? "
                        + "WHERE id = ? AND totp_secret = ? AND totp_enabled = ? AND " + ACTIVE_CREDENTIALS,
                true, usedStep, String.join(",", backupCodeHashes), accountId, expectedSecret, false,
                DatabaseTasks.timestamp(isPostgres, passwordChangedAt)) > 0, executor);
    }

    @Override
    public CompletableFuture<Boolean> useStep(Long accountId, byte[] expectedSecret, Instant passwordChangedAt, long step) {
        if (accountId == null || expectedSecret == null || passwordChangedAt == null) {
            return CompletableFuture.completedFuture(false);
        }
        return DatabaseTasks.supplyAsync(() -> update(
                "UPDATE accounts SET totp_last_step = ? "
                        + "WHERE id = ? AND totp_secret = ? AND totp_enabled = ? AND totp_last_step < ? AND "
                        + ACTIVE_CREDENTIALS,
                step, accountId, expectedSecret, true, step,
                DatabaseTasks.timestamp(isPostgres, passwordChangedAt)) > 0, executor);
    }

    @Override
    public CompletableFuture<Boolean> consumeBackupCode(Long accountId, byte[] expectedSecret,
                                                        Instant passwordChangedAt, String hash) {
        if (accountId == null || expectedSecret == null || passwordChangedAt == null || hash == null || hash.isEmpty()) {
            return CompletableFuture.completedFuture(false);
        }
        return DatabaseTasks.supplyAsync(() -> {
            Object changedAt = DatabaseTasks.timestamp(isPostgres, passwordChangedAt);
            try (Connection conn = dataSource.getConnection()) {
                return DatabaseTasks.transaction(conn, () -> {
                    List<String> codes;
                    try (PreparedStatement select = conn.prepareStatement(
                            "SELECT totp_backup_codes FROM accounts WHERE id = ? AND totp_secret = ? "
                                    + "AND totp_enabled = ? AND " + ACTIVE_CREDENTIALS
                                    + (isPostgres ? " FOR UPDATE" : ""))) {
                        select.setLong(1, accountId);
                        select.setBytes(2, expectedSecret);
                        select.setBoolean(3, true);
                        select.setObject(4, changedAt);
                        try (ResultSet rs = select.executeQuery()) {
                            codes = rs.next() ? split(rs.getString(1)) : List.of();
                        }
                    }
                    if (!codes.contains(hash)) return false;
                    List<String> remaining = new ArrayList<>(codes);
                    remaining.remove(hash);
                    try (PreparedStatement update = conn.prepareStatement(
                            "UPDATE accounts SET totp_backup_codes = ? WHERE id = ? AND totp_secret = ? "
                                    + "AND totp_enabled = ? AND " + ACTIVE_CREDENTIALS)) {
                        update.setString(1, String.join(",", remaining));
                        update.setLong(2, accountId);
                        update.setBytes(3, expectedSecret);
                        update.setBoolean(4, true);
                        update.setObject(5, changedAt);
                        return update.executeUpdate() > 0;
                    }
                });
            } catch (SQLException e) {
                throw new RuntimeException("Error using a backup code", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Boolean> replaceBackupCodes(Long accountId, byte[] expectedSecret, Instant passwordChangedAt,
                                                         long step, List<String> backupCodeHashes) {
        if (accountId == null || expectedSecret == null || passwordChangedAt == null) {
            return CompletableFuture.completedFuture(false);
        }
        return DatabaseTasks.supplyAsync(() -> update(
                "UPDATE accounts SET totp_last_step = ?, totp_backup_codes = ? "
                        + "WHERE id = ? AND totp_secret = ? AND totp_enabled = ? AND totp_last_step < ? AND "
                        + ACTIVE_CREDENTIALS,
                step, String.join(",", backupCodeHashes), accountId, expectedSecret, true, step,
                DatabaseTasks.timestamp(isPostgres, passwordChangedAt)) > 0, executor);
    }

    @Override
    public CompletableFuture<Boolean> disable(Long accountId, byte[] expectedSecret, Instant passwordChangedAt) {
        if (accountId == null || expectedSecret == null || passwordChangedAt == null) {
            return CompletableFuture.completedFuture(false);
        }
        return DatabaseTasks.supplyAsync(() -> update(
                "UPDATE accounts SET totp_secret = NULL, totp_enabled = FALSE, totp_last_step = 0, totp_backup_codes = NULL "
                        + "WHERE id = ? AND totp_secret = ? AND totp_enabled = ? AND " + ACTIVE_CREDENTIALS,
                accountId, expectedSecret, true, DatabaseTasks.timestamp(isPostgres, passwordChangedAt)) > 0, executor);
    }

    private static List<String> split(String stored) {
        return stored == null || stored.isEmpty() ? List.of() : Arrays.asList(stored.split(","));
    }

    private int update(String sql, Object... values) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                Object value = values[i];
                int index = i + 1;
                if (value == null) stmt.setObject(index, null);
                else if (value instanceof byte[] bytes) stmt.setBytes(index, bytes);
                else if (value instanceof Boolean flag) stmt.setBoolean(index, flag);
                else if (value instanceof Long number) stmt.setLong(index, number);
                else stmt.setObject(index, value);
            }
            return stmt.executeUpdate();
        } catch (SQLException e) {
            throw new RuntimeException("Error updating the authenticator state", e);
        }
    }
}
