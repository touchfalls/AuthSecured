package io.github.touchfalls.authsecured.infrastructure.database;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;

final class FailedAttempts {
    private FailedAttempts() {}

    static int increment(DataSource source, boolean postgres, long id, int limit,
                         long lockSeconds, long windowSeconds, Instant now) {
        // Compute and return the count in one write so concurrent failures cannot lose a lock or report it twice.
        String max = postgres ? "GREATEST" : "MAX";
        String expiry = postgres ? "CAST(? AS TIMESTAMPTZ)" : "?";
        String count = "(CASE WHEN status = 'LOCKED' THEN 1 ELSE 1 + " + max
                + "(0, failed_login_attempts - " + max + "(0, (? - COALESCE(last_failed_at_ms, ?)) / ?)) END)";
        String sql = "UPDATE accounts SET failed_login_attempts = " + count
                + ", status = CASE WHEN " + count + " >= ? THEN 'LOCKED' ELSE 'ACTIVE' END"
                + ", locked_until = CASE WHEN " + count + " >= ? THEN " + expiry + " ELSE NULL END"
                + ", updated_at = ?, last_failed_at_ms = ? WHERE id = ? "
                + "AND (status = 'ACTIVE' OR (status = 'LOCKED' AND locked_until <= ?)) "
                + "RETURNING failed_login_attempts";
        try (Connection connection = source.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            int index = 1;
            for (int i = 0; i < 3; i++) {
                statement.setLong(index++, now.toEpochMilli());
                statement.setLong(index++, now.toEpochMilli());
                statement.setLong(index++, windowSeconds * 1_000L);
                if (i > 0) statement.setInt(index++, limit);
            }
            Instant until = now.plusSeconds(lockSeconds);
            statement.setObject(index++, postgres ? Timestamp.from(until) : until.toString());
            statement.setObject(index++, postgres ? Timestamp.from(now) : now.toString());
            statement.setLong(index++, now.toEpochMilli());
            statement.setLong(index++, id);
            statement.setObject(index, postgres ? Timestamp.from(now) : now.toString());
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getInt(1) : 0;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Error recording a failed attempt", e);
        }
    }
}
