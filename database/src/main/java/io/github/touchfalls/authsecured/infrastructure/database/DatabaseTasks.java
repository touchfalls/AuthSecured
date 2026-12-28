package io.github.touchfalls.authsecured.infrastructure.database;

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
}
