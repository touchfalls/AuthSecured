package io.github.touchfalls.authsecured.infrastructure.database;

import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.ports.SessionRepository;

import javax.sql.DataSource;
import java.sql.*;
import java.time.Instant;
import java.time.Duration;
import java.util.Collection;
import java.util.Map;
import java.util.HashMap;
import java.util.Optional;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

public class DatabaseSessionRepository implements SessionRepository {

    private static final String SELECT_SESSION =
            "SELECT s.id, s.account_id, a.uuid AS player_uuid, s.token_hash, s.server_id, " +
            "s.created_at, s.expires_at, s.revoked_at, a.password_changed_at, a.failed_login_attempts";

    private final DataSource dataSource;
    private final ExecutorService executor;
    private final boolean isPostgres;

    public DatabaseSessionRepository(DataSource dataSource, ExecutorService executor, boolean isPostgres) {
        this.dataSource = dataSource;
        this.executor = executor;
        this.isPostgres = isPostgres;
    }

    @Override
    public CompletableFuture<Void> save(Session session) {
        return save(session, false);
    }

    @Override
    public CompletableFuture<Void> saveForDuration(Session session) {
        return save(session, isPostgres);
    }

    private CompletableFuture<Void> save(Session session, boolean databaseClock) {
        return DatabaseTasks.runAsync(() -> {
            String sql = "INSERT INTO sessions (id, account_id, token_hash, server_id, created_at, expires_at, revoked_at) " +
                    "SELECT ?, id, ?, ?, " + (databaseClock ? "COALESCE(?, clock_timestamp()), clock_timestamp() + (? * INTERVAL '1 second')" : "?, ?")
                    + ", ? FROM accounts WHERE id = ?"
                    + (session.getPasswordChangedAt() == null ? "" : " AND password_changed_at = ? AND NOT password_change_required")
                    + (isPostgres ? " FOR UPDATE" : "");
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, isPostgres ? session.getId() : session.getId().toString());
                stmt.setBytes(2, session.getTokenHash());
                stmt.setString(3, session.getServerId());
                stmt.setObject(4, databaseClock ? null : DatabaseTasks.timestamp(isPostgres, session.getCreatedAt()));
                stmt.setObject(5, databaseClock ? Duration.between(session.getCreatedAt(), session.getExpiresAt()).getSeconds()
                        : DatabaseTasks.timestamp(isPostgres, session.getExpiresAt()));
                stmt.setObject(6, DatabaseTasks.timestamp(isPostgres, session.getRevokedAt()));
                stmt.setLong(7, session.getAccountId());
                if (session.getPasswordChangedAt() != null) {
                    stmt.setObject(8, DatabaseTasks.timestamp(isPostgres, session.getPasswordChangedAt()));
                }
                if (stmt.executeUpdate() != 1) throw new IllegalStateException("Credentials changed during login");
            } catch (SQLException e) {
                throw new RuntimeException("Error saving session", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Integer> countActiveByPlayerUuid(UUID playerUuid) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql =
                    "SELECT COUNT(*) FROM sessions s JOIN accounts a ON s.account_id = a.id " +
                            "WHERE a.uuid = ? AND s.revoked_at IS NULL AND s.expires_at > " + databaseNow();
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, isPostgres ? playerUuid : playerUuid.toString());
                setNow(stmt, 2);
                try (ResultSet rs = stmt.executeQuery()) {
                    return rs.next() ? rs.getInt(1) : 0;
                }
            } catch (SQLException e) {
                throw new RuntimeException("Error counting active sessions", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Optional<Session>> findActiveByPlayerUuid(UUID playerUuid) {
        return findActive(playerUuid, null, false, Set.of());
    }

    @Override
    public CompletableFuture<Optional<Session>> findRestorableByPlayerUuid(UUID playerUuid, byte[] ipHash) {
        return findActive(playerUuid, ipHash, true, Set.of());
    }

    @Override
    public CompletableFuture<Optional<Session>> findRestorableByPlayerUuid(UUID playerUuid, byte[] ipHash,
                                                                           Set<UUID> excludedSessionIds) {
        return findActive(playerUuid, ipHash, true, excludedSessionIds == null ? Set.of() : excludedSessionIds);
    }

    private CompletableFuture<Optional<Session>> findActive(UUID playerUuid, byte[] ipHash, boolean restorable,
                                                            Set<UUID> excludedSessionIds) {
        Set<UUID> excluded = excludedSessionIds.isEmpty() ? Set.of() : Set.copyOf(excludedSessionIds);
        return DatabaseTasks.supplyAsync(() -> {
            String excludedClause = "";
            if (!excluded.isEmpty()) {
                excludedClause = isPostgres
                        ? "AND NOT (s.id = ANY(?)) "
                        : "AND s.id NOT IN (" + String.join(",", java.util.Collections.nCopies(excluded.size(), "?")) + ") ";
            }
            String sql = SELECT_SESSION + (isPostgres ? ", clock_timestamp() AS database_now " : " ")
                    + "FROM sessions s JOIN accounts a ON a.id = s.account_id "
                    + "WHERE a.uuid = ? AND s.revoked_at IS NULL AND s.expires_at > " + databaseNow() + " " +
                    (restorable ? "AND NOT a.password_change_required AND a.status <> 'SUSPENDED' AND NOT (a.status = 'LOCKED' AND a.locked_until IS NULL) " : "") +
                    // Matched in SQL, not on the newest row only: a login from a second address
                    // or a pending-revocation session must not hide a still-valid session.
                    (ipHash != null ? "AND s.token_hash = ? " : "") +
                    excludedClause +
                    "ORDER BY s.created_at DESC LIMIT 1";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                int index = 1;
                stmt.setObject(index++, isPostgres ? playerUuid : playerUuid.toString());
                setNow(stmt, index++);
                if (ipHash != null) {
                    stmt.setBytes(index++, ipHash);
                }
                Array excludedArray = null;
                try {
                    if (!excluded.isEmpty()) {
                        if (isPostgres) {
                            excludedArray = conn.createArrayOf("uuid", excluded.toArray());
                            stmt.setArray(index, excludedArray);
                        } else {
                            for (UUID id : excluded) {
                                stmt.setString(index++, id.toString());
                            }
                        }
                    }
                    Instant queryStarted = Instant.now();
                    try (ResultSet rs = stmt.executeQuery()) {
                        if (rs.next()) {
                            return Optional.of(mapResultSetToSession(rs, queryStarted));
                        }
                    }
                } finally {
                    if (excludedArray != null) excludedArray.free();
                }
            } catch (SQLException e) {
                throw new RuntimeException("Error finding active session", e);
            }
            return Optional.empty();
        }, executor);
    }

    @Override
    public CompletableFuture<Set<UUID>> findSavedSessionIds(UUID playerUuid) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "SELECT s.id FROM sessions s JOIN accounts a ON a.id = s.account_id "
                    + "WHERE a.uuid = ? AND s.revoked_at IS NULL";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, isPostgres ? playerUuid : playerUuid.toString());
                return readSessionIds(stmt);
            } catch (SQLException e) {
                throw new IllegalStateException("Error reading saved session IDs", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Set<UUID>> findSavedSessionIdsByAccount(long accountId) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "SELECT id FROM sessions WHERE account_id = ? AND revoked_at IS NULL";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setLong(1, accountId);
                return readSessionIds(stmt);
            } catch (SQLException e) {
                throw new IllegalStateException("Error reading saved session IDs", e);
            }
        }, executor);
    }

    private Set<UUID> readSessionIds(PreparedStatement stmt) throws SQLException {
        try (ResultSet rs = stmt.executeQuery()) {
            Set<UUID> ids = new HashSet<>();
            while (rs.next()) ids.add(isPostgres ? rs.getObject(1, UUID.class) : UUID.fromString(rs.getString(1)));
            return ids;
        }
    }

    @Override
    public CompletableFuture<Optional<Long>> revokeSavedSessions(UUID playerUuid, Set<UUID> sessionIds) {
        if (sessionIds.isEmpty()) return CompletableFuture.completedFuture(Optional.empty());
        Set<UUID> targets = Set.copyOf(sessionIds);
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "UPDATE sessions SET revoked_at = " + (isPostgres ? "COALESCE(?, clock_timestamp())" : "?")
                    + " WHERE account_id = (SELECT id FROM accounts WHERE uuid = ?) "
                    + "AND revoked_at IS NULL AND id = " + (isPostgres ? "ANY(?)" : "?") + " RETURNING account_id";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, isPostgres ? null : DatabaseTasks.timestamp(false, Instant.now()));
                stmt.setObject(2, isPostgres ? playerUuid : playerUuid.toString());
                return executeRevoke(conn, stmt, targets);
            } catch (SQLException e) {
                throw new IllegalStateException("Error revoking saved sessions", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Optional<Long>> revokeSavedSessionsByAccount(long accountId, Set<UUID> sessionIds) {
        if (sessionIds.isEmpty()) return CompletableFuture.completedFuture(Optional.empty());
        Set<UUID> targets = Set.copyOf(sessionIds);
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "UPDATE sessions SET revoked_at = " + (isPostgres ? "COALESCE(?, clock_timestamp())" : "?")
                    + " WHERE account_id = ? "
                    + "AND revoked_at IS NULL AND id = " + (isPostgres ? "ANY(?)" : "?") + " RETURNING account_id";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, isPostgres ? null : DatabaseTasks.timestamp(false, Instant.now()));
                stmt.setLong(2, accountId);
                return executeRevoke(conn, stmt, targets);
            } catch (SQLException e) {
                throw new IllegalStateException("Error revoking saved sessions", e);
            }
        }, executor);
    }

    private Optional<Long> executeRevoke(Connection conn, PreparedStatement stmt, Set<UUID> targets) throws SQLException {
        if (isPostgres) {
            var ids = conn.createArrayOf("uuid", targets.toArray());
            try {
                stmt.setArray(3, ids);
                return revokedAccount(stmt);
            } finally {
                ids.free();
            }
        }
        return DatabaseTasks.transaction(conn, () -> {
            Optional<Long> account = Optional.empty();
            for (UUID id : targets) {
                stmt.setString(3, id.toString());
                Optional<Long> revoked = revokedAccount(stmt);
                if (revoked.isPresent()) account = revoked;
            }
            return account;
        });
    }

    private static Optional<Long> revokedAccount(PreparedStatement stmt) throws SQLException {
        try (ResultSet rs = stmt.executeQuery()) {
            return rs.next() ? Optional.of(rs.getLong(1)) : Optional.empty();
        }
    }

    @Override
    public CompletableFuture<Boolean> isRestorable(Session session) {
        return DatabaseTasks.supplyAsync(() -> {
            boolean matchAccount = session.getAccountId() != null;
            String sql = "SELECT 1 FROM sessions s JOIN accounts a ON a.id = s.account_id "
                    + "WHERE s.id = ? " + (matchAccount ? "AND s.account_id = ? " : "")
                    + "AND s.revoked_at IS NULL AND s.expires_at > " + databaseNow() + " "
                    + "AND a.password_changed_at = ? AND NOT a.password_change_required "
                    + "AND a.status <> 'SUSPENDED' AND NOT (a.status = 'LOCKED' AND a.locked_until IS NULL)";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                int index = 1;
                stmt.setObject(index++, isPostgres ? session.getId() : session.getId().toString());
                if (matchAccount) {
                    stmt.setLong(index++, session.getAccountId());
                }
                setNow(stmt, index++);
                stmt.setObject(index, DatabaseTasks.timestamp(isPostgres, session.getPasswordChangedAt()));
                try (ResultSet rs = stmt.executeQuery()) {
                    return rs.next();
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Error rechecking saved session", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<SessionStates> findSessionStates(Collection<UUID> sessionIds) {
        if (sessionIds == null || sessionIds.isEmpty()) {
            return CompletableFuture.completedFuture(new SessionStates(Set.of(), Set.of()));
        }
        Set<UUID> missing = new HashSet<>(sessionIds);
        return DatabaseTasks.supplyAsync(() -> {
            String sql = isPostgres
                    ? "SELECT s.id, s.revoked_at, clock_timestamp() FROM (VALUES (1)) AS v(n) LEFT JOIN sessions s ON s.id = ANY(?)"
                    : "SELECT id, revoked_at FROM sessions WHERE id IN ("
                      + String.join(",", java.util.Collections.nCopies(missing.size(), "?")) + ")";
            try (Connection conn = dataSource.getConnection(); PreparedStatement stmt = conn.prepareStatement(sql)) {
                Array ids = null;
                try {
                    if (isPostgres) {
                        ids = conn.createArrayOf("uuid", missing.toArray());
                        stmt.setArray(1, ids);
                    } else {
                        int i = 1;
                        for (UUID id : missing) stmt.setString(i++, id.toString());
                    }
                    Set<UUID> revoked = new HashSet<>();
                    Instant checkedAt = null;
                    try (ResultSet rs = stmt.executeQuery()) {
                        while (rs.next()) {
                            if (isPostgres) checkedAt = rs.getTimestamp(3).toInstant();
                            String rawId = rs.getString(1);
                            if (rawId == null) continue;
                            UUID id = UUID.fromString(rawId);
                            missing.remove(id);
                            if (rs.getObject(2) != null) revoked.add(id);
                        }
                    }
                    return new SessionStates(Set.copyOf(revoked), Set.copyOf(missing), checkedAt);
                } finally {
                    if (ids != null) ids.free();
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Error checking saved sessions", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Summary> summary(UUID playerUuid) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "SELECT COUNT(*) OVER (), s.expires_at" + (isPostgres ? ", clock_timestamp()" : "")
                    + " FROM sessions s JOIN accounts a ON a.id = s.account_id "
                    + "WHERE a.uuid = ? AND s.revoked_at IS NULL AND s.expires_at > " + databaseNow() + " ORDER BY s.created_at DESC LIMIT 1";
            try (Connection conn = dataSource.getConnection(); PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, isPostgres ? playerUuid : playerUuid.toString());
                setNow(stmt, 2);
                Instant queryStarted = Instant.now();
                try (ResultSet rs = stmt.executeQuery()) {
                    if (!rs.next()) return new Summary(0, null);
                    return new Summary(rs.getInt(1), isPostgres
                            ? localExpiry(queryStarted, rs.getTimestamp(3).toInstant(), rs.getTimestamp(2).toInstant())
                            : Instant.parse(rs.getString(2)));
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Error reading session summary", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Map<Long, Instant>> credentialTimes(Collection<Long> accountIds) {
        return DatabaseTasks.supplyAsync(() -> {
            Map<Long, Instant> times = new HashMap<>();
            String sql = "SELECT id, password_changed_at FROM accounts WHERE id IN ("
                    + String.join(",", java.util.Collections.nCopies(accountIds.size(), "?")) + ")"
                    + " AND status <> 'SUSPENDED' AND NOT (status = 'LOCKED' AND locked_until IS NULL)";
            try (Connection conn = dataSource.getConnection(); PreparedStatement stmt = conn.prepareStatement(sql)) {
                int i = 1;
                for (long id : accountIds) stmt.setLong(i++, id);
                try (ResultSet rs = stmt.executeQuery()) {
                    while (rs.next()) times.put(rs.getLong(1),
                            isPostgres ? rs.getTimestamp(2).toInstant() : Instant.parse(rs.getString(2)));
                }
                return times;
            } catch (SQLException e) {
                throw new IllegalStateException("Error checking online accounts", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Void> extendActive(Collection<UUID> sessionIds, Instant expiresAt) {
        return DatabaseTasks.runAsync(() -> {
            String sql = "UPDATE sessions SET expires_at = ? WHERE revoked_at IS NULL AND expires_at > ? "
                    + "AND id = " + (isPostgres ? "ANY(?)" : "?");
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, DatabaseTasks.timestamp(isPostgres, expiresAt));
                stmt.setObject(2, DatabaseTasks.timestamp(isPostgres, Instant.now()));
                if (isPostgres) {
                    var ids = conn.createArrayOf("uuid", sessionIds.toArray());
                    try {
                        stmt.setArray(3, ids);
                        stmt.executeUpdate();
                    } finally {
                        ids.free();
                    }
                } else {
                    for (UUID sessionId : sessionIds) {
                        stmt.setString(3, sessionId.toString());
                        stmt.addBatch();
                    }
                    DatabaseTasks.transaction(conn, stmt::executeBatch);
                }
            } catch (SQLException e) {
                throw new RuntimeException("Error extending active sessions", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Void> extendActiveForDuration(Collection<UUID> sessionIds, long seconds) {
        if (!isPostgres) return extendActive(sessionIds, Instant.now().plusSeconds(seconds));
        return DatabaseTasks.runAsync(() -> {
            String sql = "UPDATE sessions SET expires_at = clock_timestamp() + (? * INTERVAL '1 second') "
                    + "WHERE revoked_at IS NULL AND expires_at > clock_timestamp() AND id = ANY(?)";
            try (Connection conn = dataSource.getConnection(); PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setLong(1, seconds);
                Array ids = conn.createArrayOf("uuid", sessionIds.toArray());
                try {
                    stmt.setArray(2, ids);
                    stmt.executeUpdate();
                } finally {
                    ids.free();
                }
            } catch (SQLException e) {
                throw new RuntimeException("Error extending active sessions", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Void> deleteExpired() {
        return DatabaseTasks.runAsync(() -> {
            Instant now = Instant.now();
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement("DELETE FROM sessions WHERE expires_at <= " + databaseNow() + " AND revoked_at IS NULL");
                 PreparedStatement revoked = conn.prepareStatement("DELETE FROM sessions WHERE revoked_at IS NOT NULL AND revoked_at <= "
                         + (isPostgres ? "clock_timestamp() - INTERVAL '" + REVOKED_RETENTION_SECONDS + " seconds'" : "?"))) {
                setNow(stmt, 1);
                stmt.executeUpdate();
                if (!isPostgres) revoked.setObject(1, DatabaseTasks.timestamp(false, now.minusSeconds(REVOKED_RETENTION_SECONDS)));
                revoked.executeUpdate();
            } catch (SQLException e) {
                throw new RuntimeException("Error deleting expired sessions", e);
            }
        }, executor);
    }

    private String databaseNow() { return isPostgres ? "COALESCE(?, clock_timestamp())" : "?"; }

    private void setNow(PreparedStatement stmt, int index) throws SQLException {
        stmt.setObject(index, isPostgres ? null : DatabaseTasks.timestamp(false, Instant.now()));
    }

    private static Instant localExpiry(Instant queryStarted, Instant databaseNow, Instant expiresAt) {
        return queryStarted.plus(Duration.between(databaseNow, expiresAt));
    }

    private Session mapResultSetToSession(ResultSet rs, Instant queryStarted) throws SQLException {
        UUID id = isPostgres ? rs.getObject("id", UUID.class) : UUID.fromString(rs.getString("id"));
        Long accountId = rs.getLong("account_id");
        byte[] tokenHash = rs.getBytes("token_hash");
        String serverId = rs.getString("server_id");
        Instant createdAt = isPostgres ? rs.getTimestamp("created_at").toInstant() : Instant.parse(rs.getString("created_at"));
        Instant expiresAt = isPostgres
                ? localExpiry(queryStarted, rs.getTimestamp("database_now").toInstant(), rs.getTimestamp("expires_at").toInstant())
                : Instant.parse(rs.getString("expires_at"));
        Timestamp revokedTs = isPostgres ? rs.getTimestamp("revoked_at") : null;
        String revokedStr = !isPostgres ? rs.getString("revoked_at") : null;
        Instant revokedAt = isPostgres ? (revokedTs != null ? revokedTs.toInstant() : null) : (revokedStr != null ? Instant.parse(revokedStr) : null);

        UUID playerUuid = isPostgres ? rs.getObject("player_uuid", UUID.class) : UUID.fromString(rs.getString("player_uuid"));
        return new Session(id, accountId, playerUuid, tokenHash, serverId, createdAt, expiresAt, revokedAt,
                isPostgres ? rs.getTimestamp("password_changed_at").toInstant() : Instant.parse(rs.getString("password_changed_at")),
                rs.getInt("failed_login_attempts"));
    }
}
