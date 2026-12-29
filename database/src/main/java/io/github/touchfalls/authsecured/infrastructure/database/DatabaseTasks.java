package io.github.touchfalls.authsecured.infrastructure.database;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Supplier;

/** A full queue must fail the operation through its future, without running JDBC on the game thread. */
final class DatabaseTasks {
    private DatabaseTasks() {}

    static <T> CompletableFuture<T> supplyAsync(Supplier<T> task, Executor executor) {
        try {
            return CompletableFuture.supplyAsync(task, executor);
        } catch (RejectedExecutionException rejected) {
            return CompletableFuture.failedFuture(rejected);
        }
    }

    static CompletableFuture<Void> runAsync(Runnable task, Executor executor) {
        return supplyAsync(() -> {
            task.run();
            return null;
        }, executor);
    }

    private static final DateTimeFormatter SQLITE_TIME = new DateTimeFormatterBuilder().appendInstant(9).toFormatter();

    static Object timestamp(boolean postgres, Instant value) {
        if (value == null) return null;
        return postgres ? Timestamp.from(value) : SQLITE_TIME.format(value);
    }

    interface Transaction<T> {
        T run() throws SQLException;
    }

    static <T> T transaction(Connection connection, Transaction<T> work) throws SQLException {
        connection.setAutoCommit(false);
        try {
            T result = work.run();
            connection.commit();
            return result;
        } catch (SQLException | RuntimeException | Error failure) {
            connection.rollback();
            throw failure;
        } finally {
            connection.setAutoCommit(true);
        }
    }
}
