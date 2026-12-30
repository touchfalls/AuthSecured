package io.github.touchfalls.authsecured.infrastructure.redis;

import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.RateLimitStore;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;
import redis.clients.jedis.exceptions.JedisAccessControlException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

public class RedisRateLimitStore implements RateLimitStore {

    // INCR and EXPIRE as two separate calls can leave a key with no expiry if the
    // connection drops in between; that key would then count forever and never
    // reset. One script makes the increment and the TTL atomic.
    private static final String INCREMENT_WITH_EXPIRY_SCRIPT =
            "local count = redis.call('INCR', KEYS[1]) "
                    + "if count == 1 or redis.call('TTL', KEYS[1]) == -1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end "
                    + "return count";
    private static final String RESET_OLDER_LOCKS_SCRIPT = """
            local now = redis.pcall('TIME')
            if not now[1] then return end
            local nowMillis = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000)
            for i, key in ipairs(KEYS) do
                local value = redis.pcall('GET', key)
                local duration = type(value) == 'string' and tonumber(value:match('^LOCKED:(%d+)$'))
                if duration then
                    local ttl = redis.call('PTTL', key)
                    if ttl >= 0 and nowMillis + ttl - duration * 1000 < tonumber(ARGV[i]) then
                        redis.call('DEL', key)
                    end
                end
            end
            """;
    private static final int MAX_PENDING_RESETS = 10_000;
    private static final long OPERATION_TIMEOUT_SECONDS = 5;

    private final JedisPool jedisPool;
    private final MemoryRateLimitStore fallbackStore;
    private final PlatformLogger logger;
    private final Executor executor;
    private final boolean required;
    private final long retryMillis;
    private final LongSupplier nanoTime;
    private final AtomicLong degradedUntilMillis = new AtomicLong();
    private final AtomicBoolean failureLogged = new AtomicBoolean();
    private final Map<String, Long> pendingResets = new LinkedHashMap<>();

    public RedisRateLimitStore(JedisPool jedisPool, PlatformLogger logger) {
        this(jedisPool, logger, java.util.concurrent.ForkJoinPool.commonPool());
    }

    public RedisRateLimitStore(JedisPool jedisPool, PlatformLogger logger, Executor executor) {
        this(jedisPool, logger, executor, false);
    }

    public RedisRateLimitStore(JedisPool jedisPool, PlatformLogger logger, Executor executor,
                               boolean required) {
        this(jedisPool, logger, executor, required, 60_000);
    }

    /** @param retryMillis how long local limits are used after a failure before Redis is tried again */
    public RedisRateLimitStore(JedisPool jedisPool, PlatformLogger logger, Executor executor,
                               boolean required, long retryMillis) {
        this(jedisPool, logger, executor, required, retryMillis, System::nanoTime);
    }

    RedisRateLimitStore(JedisPool jedisPool, PlatformLogger logger, Executor executor,
                        boolean required, long retryMillis, LongSupplier nanoTime) {
        this.retryMillis = retryMillis;
        this.jedisPool = jedisPool;
        this.fallbackStore = new MemoryRateLimitStore();
        this.logger = logger;
        this.executor = executor;
        this.required = required;
        this.nanoTime = nanoTime;
    }

    public void checkStartup() {
        try (Jedis jedis = jedisPool.getResource()) {
            if (!"PONG".equalsIgnoreCase(jedis.ping())) throw new IllegalStateException("Redis ping failed");
        } catch (RuntimeException error) {
            if (required) throw error;
            markUnavailable();
        }
    }

    public boolean isDegraded() { return failureLogged.get(); }

    private boolean coolingDown() { return System.currentTimeMillis() < degradedUntilMillis.get(); }

    @Override
    public CompletableFuture<Integer> incrementAndGet(String key, long windowSeconds) {
        return execute(jedis -> {
            Object result = jedis.eval(INCREMENT_WITH_EXPIRY_SCRIPT,
                    List.of(key), List.of(Long.toString(windowSeconds)));
            return ((Number) result).intValue();
        }, () -> fallbackStore.incrementAndGet(key, windowSeconds), () -> {});
    }

    @Override
    public CompletableFuture<Boolean> isLocked(String lockKey) {
        return execute(jedis -> jedis.exists(lockKey), () -> fallbackStore.isLocked(lockKey), () -> {});
    }

    @Override
    public CompletableFuture<Void> setLock(String lockKey, long lockSeconds) {
        return execute(jedis -> {
            jedis.setex(lockKey, lockSeconds, "LOCKED:" + lockSeconds);
            return null;
        }, () -> fallbackStore.setLock(lockKey, lockSeconds), () -> {});
    }

    @Override
    public CompletableFuture<Void> reset(String key) {
        return execute(jedis -> {
            jedis.del(key);
            return null;
        }, () -> fallbackStore.reset(key), () -> {});
    }

    @Override
    public CompletableFuture<Void> resetAccount(String counterKey, long windowSeconds, String lockKey, long lockSeconds) {
        long requestedNanos = nanoTime.getAsLong();
        Runnable recordPending = () -> {
            // INCR preserves the expiry, so the shared counter may contain newer attempts.
            if (jedisPool != null && lockKey != null && lockSeconds > 0) {
                rememberReset(lockKey, requestedNanos);
            }
        };
        CompletableFuture<Void> local = required ? CompletableFuture.completedFuture(null)
                : fallbackStore.resetAccount(counterKey, windowSeconds, lockKey, lockSeconds);
        return local.thenCompose(ignored -> execute(jedis -> {
            if (nanoTime.getAsLong() - requestedNanos >= TimeUnit.SECONDS.toNanos(OPERATION_TIMEOUT_SECONDS)) {
                throw new IllegalStateException("Redis reset timed out before dispatch");
            }
            jedis.del(counterKey, lockKey);
            clearSupersededReset(lockKey, requestedNanos);
            return null;
        }, () -> CompletableFuture.completedFuture(null), recordPending));
    }

    private void rememberReset(String key, long requestedNanos) {
        synchronized (pendingResets) {
            Long previous = pendingResets.get(key);
            if (previous != null && previous - requestedNanos >= 0) return;
            pendingResets.remove(key);
            // shortcut: the oldest intent can expire naturally at capacity; use durable reset tracking if needed.
            if (pendingResets.size() == MAX_PENDING_RESETS) {
                pendingResets.remove(pendingResets.keySet().iterator().next());
            }
            pendingResets.put(key, requestedNanos);
        }
    }

    private void clearSupersededReset(String key, long requestedNanos) {
        synchronized (pendingResets) {
            Long previous = pendingResets.get(key);
            if (previous != null && previous - requestedNanos <= 0) {
                pendingResets.remove(key, previous);
            }
        }
    }

    private void reconcilePendingResets(Jedis jedis) {
        Map<String, Long> pending;
        synchronized (pendingResets) {
            if (pendingResets.isEmpty()) return;
            pending = Map.copyOf(pendingResets);
        }

        try {
            List<String> serverTime = jedis.time();
            long receiptNanos = nanoTime.getAsLong();
            long serverMillis = Long.parseLong(serverTime.getFirst()) * 1_000 + Long.parseLong(serverTime.getLast()) / 1_000;
            List<String> keys = new ArrayList<>(pending.size());
            List<String> cutoffs = new ArrayList<>(pending.size());
            pending.forEach((key, requestedNanos) -> {
                // Measuring through receipt places the cutoff at or before the request on the Redis clock.
                long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(receiptNanos - requestedNanos);
                keys.add(key);
                cutoffs.add(Long.toString(serverMillis - elapsedMillis));
            });
            jedis.eval(RESET_OLDER_LOCKS_SCRIPT, keys, cutoffs);
        } catch (JedisAccessControlException denied) {
            // Restricted Redis users can leave old locks to expire and still use shared rate limits.
            if (denied.getMessage() == null || !denied.getMessage().startsWith("NOPERM ")) throw denied;
        }
        synchronized (pendingResets) {
            pending.forEach(pendingResets::remove);
        }
    }

    private <T> CompletableFuture<T> execute(Function<Jedis, T> action, Supplier<CompletableFuture<T>> fallback,
                                             Runnable onUnavailable) {
        if (jedisPool == null || coolingDown()) {
            onUnavailable.run();
            return required ? unavailable() : fallback.get();
        }
        return withFallback(() -> CompletableFuture.supplyAsync(() -> {
            try (Jedis jedis = jedisPool.getResource()) {
                reconcilePendingResets(jedis);
                return action.apply(jedis);
            } catch (Exception e) {
                throw new IllegalStateException("Redis operation failed", e);
            }
        }, executor), fallback, onUnavailable);
    }

    private <T> CompletableFuture<T> withFallback(Supplier<CompletableFuture<T>> submit,
                                                   Supplier<CompletableFuture<T>> fallback,
                                                   Runnable onUnavailable) {
        CompletableFuture<T> operation;
        try {
            operation = submit.get();
        } catch (java.util.concurrent.RejectedExecutionException rejected) {
            operation = CompletableFuture.failedFuture(rejected);
        }
        return operation.orTimeout(OPERATION_TIMEOUT_SECONDS, TimeUnit.SECONDS).whenComplete((result, error) -> {
            if (error == null && !coolingDown() && failureLogged.compareAndSet(true, false)) {
                logger.info("Redis is reachable again; shared rate limits are back in use.");
            }
        }).exceptionallyCompose(error -> {
            markUnavailable();
            onUnavailable.run();
            if (required) return unavailable();
            return fallback.get();
        });
    }

    private void markUnavailable() {
        degradedUntilMillis.set(System.currentTimeMillis() + retryMillis);
        if (failureLogged.compareAndSet(false, true)) {
            logger.severe(required
                    ? "Required Redis failed; authentication operations will be rejected. Connection details are hidden."
                    : "Redis failed; rate limits are local to this server until it answers again "
                    + "(retried every minute). Connection details are hidden.");
        }
    }

    private static <T> CompletableFuture<T> unavailable() {
        return CompletableFuture.failedFuture(new IllegalStateException("Required Redis is unavailable"));
    }
}
