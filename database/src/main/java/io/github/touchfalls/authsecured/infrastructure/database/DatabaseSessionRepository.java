package io.github.touchfalls.authsecured.infrastructure.database;

import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.ports.SessionRepository;

import javax.sql.DataSource;
import java.sql.*;
import java.time.Instant;
import java.util.Collection;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

public class DatabaseSessionRepository implements SessionRepository {

    private static final String SELECT_SESSION =
            "SELECT s.id, s.account_id, a.uuid AS player_uuid, s.token_hash, s.server_id, " +
            "s.created_at, s.expires_at, s.revoked_at FROM sessions s JOIN accounts a ON a.id = s.account_id ";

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
        return DatabaseTasks.runAsync(() -> {
            String sql = "INSERT INTO sessions (id, account_id, token_hash, server_id, created_at, expires_at, revoked_at) " +
                    "VALUES (?, ?, ?, ?, ?, ?, ?)";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, isPostgres ? session.getId() : session.getId().toString());
                stmt.setLong(2, session.getAccountId());
                stmt.setBytes(3, session.getTokenHash());
                stmt.setString(4, session.getServerId());
                stmt.setObject(5, DatabaseTasks.timestamp(isPostgres, session.getCreatedAt()));
                stmt.setObject(6, DatabaseTasks.timestamp(isPostgres, session.getExpiresAt()));
                stmt.setObject(7, DatabaseTasks.timestamp(isPostgres, session.getRevokedAt()));
                stmt.executeUpdate();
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
                            "WHERE a.uuid = ? AND s.revoked_at IS NULL AND s.expires_at > ?";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, isPostgres ? playerUuid : playerUuid.toString());
                stmt.setObject(2, DatabaseTasks.timestamp(isPostgres, Instant.now()));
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
        return findActive(playerUuid, null, false);
    }

    @Override
    public CompletableFuture<Optional<Session>> findRestorableByPlayerUuid(UUID playerUuid, byte[] ipHash) {
        return findActive(playerUuid, ipHash, true);
    }

    private CompletableFuture<Optional<Session>> findActive(UUID playerUuid, byte[] ipHash, boolean restorable) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = SELECT_SESSION +
                    "WHERE a.uuid = ? AND s.revoked_at IS NULL AND s.expires_at > ? " +
                    (restorable ? "AND a.status <> 'SUSPENDED' AND NOT (a.status = 'LOCKED' AND a.locked_until IS NULL) " : "") +
                    // Matched in SQL, not on the newest row only: a login from a second address
                    // must not hide the still-valid session of the first one.
                    (ipHash != null ? "AND s.token_hash = ? " : "") +
                    "ORDER BY s.created_at DESC LIMIT 1";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                int index = 1;
                stmt.setObject(index++, isPostgres ? playerUuid : playerUuid.toString());
                stmt.setObject(index++, DatabaseTasks.timestamp(isPostgres, Instant.now()));
                if (ipHash != null) {
                    stmt.setBytes(index, ipHash);
                }
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(mapResultSetToSession(rs));
                    }
                }
            } catch (SQLException e) {
                throw new RuntimeException("Error finding active session", e);
            }
            return Optional.empty();
        }, executor);
    }

    @Override
    public CompletableFuture<Boolean> revokeAllForAccount(Long accountId) {
        return DatabaseTasks.supplyAsync(() -> {
            String sql = "UPDATE sessions SET revoked_at = ? WHERE account_id = ? AND revoked_at IS NULL";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, DatabaseTasks.timestamp(isPostgres, Instant.now()));
                stmt.setLong(2, accountId);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new RuntimeException("Error revoking all sessions for account", e);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Void> extendActive(Collection<UUID> playerUuids, Instant expiresAt) {
        return DatabaseTasks.runAsync(() -> {
            String sql = "UPDATE sessions SET expires_at = ? WHERE revoked_at IS NULL AND expires_at > ? "
                    + "AND account_id IN (SELECT id FROM accounts WHERE uuid = " + (isPostgres ? "ANY(?))" : "?)");
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setObject(1, DatabaseTasks.timestamp(isPostgres, expiresAt));
                stmt.setObject(2, DatabaseTasks.timestamp(isPostgres, Instant.now()));
                if (isPostgres) {
                    var ids = conn.createArrayOf("uuid", playerUuids.toArray());
                    try {
                        stmt.setArray(3, ids);
                        stmt.executeUpdate();
                    } finally {
                        ids.free();
                    }
                } else {
                    for (UUID playerUuid : playerUuids) {
                        stmt.setString(3, playerUuid.toString());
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
    public CompletableFuture<Void> deleteExpired() {
        return DatabaseTasks.runAsync(() -> {
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement("DELETE FROM sessions WHERE expires_at <= ?");
                 PreparedStatement revoked = conn.prepareStatement("DELETE FROM sessions WHERE revoked_at IS NOT NULL")) {
                stmt.setObject(1, DatabaseTasks.timestamp(isPostgres, Instant.now()));
                stmt.executeUpdate();
                revoked.executeUpdate();
            } catch (SQLException e) {
                throw new RuntimeException("Error deleting expired sessions", e);
            }
        }, executor);
    }

    private Session mapResultSetToSession(ResultSet rs) throws SQLException {
        UUID id = isPostgres ? rs.getObject("id", UUID.class) : UUID.fromString(rs.getString("id"));
        Long accountId = rs.getLong("account_id");
        byte[] tokenHash = rs.getBytes("token_hash");
        String serverId = rs.getString("server_id");
        Instant createdAt = isPostgres ? rs.getTimestamp("created_at").toInstant() : Instant.parse(rs.getString("created_at"));
        Instant expiresAt = isPostgres ? rs.getTimestamp("expires_at").toInstant() : Instant.parse(rs.getString("expires_at"));
        Timestamp revokedTs = isPostgres ? rs.getTimestamp("revoked_at") : null;
        String revokedStr = !isPostgres ? rs.getString("revoked_at") : null;
        Instant revokedAt = isPostgres ? (revokedTs != null ? revokedTs.toInstant() : null) : (revokedStr != null ? Instant.parse(revokedStr) : null);

        UUID playerUuid = isPostgres ? rs.getObject("player_uuid", UUID.class) : UUID.fromString(rs.getString("player_uuid"));
        return new Session(id, accountId, playerUuid, tokenHash, serverId, createdAt, expiresAt, revokedAt);
    }
}
