package io.github.touchfalls.authsecured.ports;

import java.util.concurrent.CompletableFuture;

public interface RateLimitStore {
    CompletableFuture<Integer> incrementAndGet(String key, long windowSeconds);
    CompletableFuture<Boolean> isLocked(String lockKey);
    CompletableFuture<Void> setLock(String lockKey, long lockSeconds);
    CompletableFuture<Void> reset(String key);

    default CompletableFuture<Void> resetAccount(String counterKey, long windowSeconds, String lockKey, long lockSeconds) {
        return reset(counterKey).thenCompose(ignored -> reset(lockKey));
    }
}
