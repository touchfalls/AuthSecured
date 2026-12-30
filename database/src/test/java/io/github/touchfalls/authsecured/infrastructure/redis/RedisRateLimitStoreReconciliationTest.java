package io.github.touchfalls.authsecured.infrastructure.redis;

import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.Test;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;
import redis.clients.jedis.exceptions.JedisAccessControlException;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class RedisRateLimitStoreReconciliationTest {

    private static final PlatformLogger LOGGER = new PlatformLogger() {
        @Override public void info(String message) {}
        @Override public void warning(String message) {}
        @Override public void severe(String message) {}
    };

    private static final class FakeRedisServer {
        final AtomicLong clockMillis = new AtomicLong(1_000_000L);
        final AtomicBoolean online = new AtomicBoolean(true);
        final Map<String, Long> expiries = new HashMap<>();
        final Map<String, Long> counters = new HashMap<>();
        final Map<String, String> locks = new HashMap<>();

        long nanoTime() {
            return TimeUnit.MILLISECONDS.toNanos(clockMillis.get());
        }

        void advanceMillis(long delta) {
            clockMillis.addAndGet(delta);
        }

        void putLock(String key, long ttlSeconds) {
            putLock(key, ttlSeconds, "LOCKED:" + ttlSeconds);
        }

        void putLock(String key, long ttlSeconds, String value) {
            locks.put(key, value);
            expiries.put(key, clockMillis.get() + ttlSeconds * 1_000L);
        }

        long incrementCounter(String key, long windowSeconds) {
            long now = clockMillis.get();
            Long exp = expiries.get(key);
            if (exp == null || exp <= now) {
                counters.put(key, 1L);
                expiries.put(key, now + windowSeconds * 1_000L);
                return 1L;
            }
            long next = counters.getOrDefault(key, 0L) + 1L;
            counters.put(key, next);
            return next;
        }

        boolean exists(String key) {
            Long exp = expiries.get(key);
            if (exp == null || exp <= clockMillis.get()) {
                remove(key);
                return false;
            }
            return true;
        }

        long pttl(String key) {
            Long exp = expiries.get(key);
            if (exp == null) return -2L;
            long remaining = exp - clockMillis.get();
            if (remaining <= 0) {
                remove(key);
                return -2L;
            }
            return remaining;
        }

        boolean remove(String key) {
            counters.remove(key);
            locks.remove(key);
            return expiries.remove(key) != null;
        }

        List<String> time() {
            long now = clockMillis.get();
            return List.of(Long.toString(now / 1_000), Long.toString(now % 1_000 * 1_000));
        }

        Object eval(String script, List<String> keys, List<String> args) {
            if (script.contains("INCR")) {
                return incrementCounter(keys.getFirst(), Long.parseLong(args.getFirst()));
            }
            for (int i = 0; i < keys.size(); i++) {
                String key = keys.get(i);
                String lock = locks.get(key);
                if (lock == null || !lock.startsWith("LOCKED:")) continue;
                long expiry = pttl(key);
                long durationMillis = Long.parseLong(lock.substring("LOCKED:".length())) * 1_000;
                long writtenAt = clockMillis.get() + expiry - durationMillis;
                if (expiry >= 0 && writtenAt < Long.parseLong(args.get(i))) remove(key);
            }
            return null;
        }

        JedisPool createPool() {
            JedisPool pool = mock(JedisPool.class);
            Jedis jedis = mock(Jedis.class);
            when(pool.getResource()).thenAnswer(invocation -> {
                if (!online.get()) throw new IllegalStateException("Redis offline");
                return jedis;
            });
            when(jedis.exists(anyString())).thenAnswer(inv -> exists(inv.getArgument(0)));
            when(jedis.setex(anyString(), anyLong(), anyString())).thenAnswer(inv -> {
                putLock(inv.getArgument(0), inv.getArgument(1), inv.getArgument(2));
                return "OK";
            });
            when(jedis.del(any(String[].class))).thenAnswer(inv -> {
                String[] keys = (String[]) inv.getRawArguments()[0];
                long removed = 0;
                for (String key : keys) {
                    if (remove(key)) removed++;
                }
                return removed;
            });
            when(jedis.del(anyString())).thenAnswer(inv -> remove(inv.getArgument(0)) ? 1L : 0L);
            when(jedis.time()).thenAnswer(inv -> time());
            when(jedis.eval(anyString(), anyList(), anyList())).thenAnswer(inv ->
                    eval(inv.getArgument(0), inv.getArgument(1), inv.getArgument(2)));
            return pool;
        }
    }

    @Test
    void staleLockIsClearedWhenOptionalRedisRecoversAndHealthyResetClearsBothKeys() {
        var redis = new FakeRedisServer();
        var store = new RedisRateLimitStore(redis.createPool(), LOGGER, Runnable::run, false, 0, redis::nanoTime);
        String counterKey = "authsecured:ratelimit:account:steve";
        String lockKey = "authsecured:lock:account:steve";

        // Before outage: 4 failed attempts and an active lock exist in shared Redis.
        for (int i = 0; i < 4; i++) assertEquals(i + 1, store.incrementAndGet(counterKey, 600).join());
        store.setLock(lockKey, 900).join();
        assertTrue(store.isLocked(lockKey).join());

        redis.advanceMillis(2_000);
        redis.online.set(false);
        assertEquals(1, store.incrementAndGet(counterKey, 600).join());
        store.setLock(lockKey, 900).join();
        assertTrue(store.isLocked(lockKey).join());
        store.resetAccount(counterKey, 600, lockKey, 900).join();
        assertTrue(store.isDegraded());
        assertFalse(store.isLocked(lockKey).join(), "optional Redis stays usable in local mode during outage");
        assertEquals(1, store.incrementAndGet(counterKey, 600).join());

        redis.advanceMillis(5_000);
        redis.online.set(true);
        assertFalse(store.isLocked(lockKey).join(), "stale pre-outage lock must not come back");
        assertEquals(5, store.incrementAndGet(counterKey, 600).join());
        assertFalse(store.isDegraded());

        store.setLock(lockKey, 900).join();
        store.resetAccount(counterKey, 600, lockKey, 900).join();
        assertFalse(store.isLocked(lockKey).join());
        assertEquals(1, store.incrementAndGet(counterKey, 600).join());
    }

    @Test
    void newerLockAndIncrementOfExistingCounterArePreservedOnRecovery() {
        var redis = new FakeRedisServer();
        var store = new RedisRateLimitStore(redis.createPool(), LOGGER, Runnable::run, false, 0, redis::nanoTime);
        String counterKey = "authsecured:ratelimit:account:alex";
        String lockKey = "authsecured:lock:account:alex";

        assertEquals(1, redis.incrementCounter(counterKey, 600));
        redis.advanceMillis(1_000);
        redis.online.set(false);
        store.resetAccount(counterKey, 600, lockKey, 900).join();

        // Another server increments the pre-existing counter without refreshing its expiry.
        redis.advanceMillis(2_000);
        assertEquals(2, redis.incrementCounter(counterKey, 600));
        assertEquals(597_000, redis.pttl(counterKey));
        redis.putLock(lockKey, 60);

        redis.advanceMillis(5_000);
        redis.online.set(true);
        assertTrue(store.isLocked(lockKey).join(), "newer lock with shorter duration must be preserved");
        assertEquals(3, store.incrementAndGet(counterKey, 600).join(),
                "newer counter written after reset must be preserved");
    }

    @Test
    void requiredRedisBlocksLoginsDuringOutageAndStillReconcilesCleanupOnRecovery() {
        var redis = new FakeRedisServer();
        var store = new RedisRateLimitStore(redis.createPool(), LOGGER, Runnable::run, true, 0, redis::nanoTime);
        String counterKey = "authsecured:ratelimit:account:bob";
        String lockKey = "authsecured:lock:account:bob";

        // Pre-outage lock and counter in shared Redis.
        assertEquals(1, store.incrementAndGet(counterKey, 600).join());
        store.setLock(lockKey, 900).join();

        // Outage: required Redis rejects logins AND rejects resetAccount, while remembering the cleanup intent.
        redis.advanceMillis(1_000);
        redis.online.set(false);
        assertTrue(store.isLocked(lockKey).isCompletedExceptionally(), "required Redis must block logins while down");
        assertTrue(store.resetAccount(counterKey, 600, lockKey, 900).isCompletedExceptionally());
        assertTrue(store.isDegraded());

        // Recovery reconciles the stale lock and preserves the shared counter.
        redis.advanceMillis(3_000);
        redis.online.set(true);
        assertFalse(store.isLocked(lockKey).join());
        assertEquals(2, store.incrementAndGet(counterKey, 600).join());
        assertFalse(store.isDegraded());
    }

    @Test
    void ambiguousAndLegacyLocksSurviveReconciliation() {
        var redis = new FakeRedisServer();
        var store = new RedisRateLimitStore(redis.createPool(), LOGGER, Runnable::run, false, 0, redis::nanoTime);
        String staleCounter = "authsecured:ratelimit:account:same_ms";
        String staleLock = "authsecured:lock:account:same_ms";
        String legacyCounter = "authsecured:ratelimit:account:legacy";
        String legacyLock = "authsecured:lock:account:legacy";

        redis.putLock(legacyLock, 900, "LOCKED");
        redis.advanceMillis(4_000);
        redis.putLock(staleLock, 900);
        redis.online.set(false);
        store.resetAccount(staleCounter, 600, staleLock, 900).join();
        store.resetAccount(legacyCounter, 600, legacyLock, 900).join();

        redis.advanceMillis(4_000);
        redis.online.set(true);
        assertTrue(store.isLocked(staleLock).join(), "the order is uncertain in the same millisecond");
        assertTrue(store.isLocked(legacyLock).join(), "the duration used to create the legacy lock is unknown");
    }

    @Test
    void recoveryRoundTripDoesNotMakeRecentLocksLookOld() {
        var redis = new FakeRedisServer();
        JedisPool pool = redis.createPool();
        Jedis jedis = pool.getResource();
        var store = new RedisRateLimitStore(pool, LOGGER, Runnable::run, false, 0, redis::nanoTime);

        redis.putLock("old-lock", 900);
        redis.advanceMillis(2_000);
        redis.online.set(false);
        store.resetAccount("old-counter", 600, "old-lock", 900).join();
        store.resetAccount("recent-counter", 600, "recent-lock", 900).join();
        redis.advanceMillis(1);
        redis.putLock("recent-lock", 900);
        redis.online.set(true);

        doAnswer(inv -> {
            List<String> sample = redis.time();
            redis.advanceMillis(20);
            return sample;
        }).when(jedis).time();
        doAnswer(inv -> {
            redis.advanceMillis(50);
            return redis.eval(inv.getArgument(0), inv.getArgument(1), inv.getArgument(2));
        }).when(jedis).eval(anyString(), anyList(), anyList());

        assertTrue(store.isLocked("recent-lock").join());
        assertFalse(store.isLocked("old-lock").join());
    }

    @Test
    void borrowingRedisPastTheResetDeadlineDoesNotDeleteSharedKeys() {
        var redis = new FakeRedisServer();
        JedisPool pool = redis.createPool();
        Jedis jedis = pool.getResource();
        var store = new RedisRateLimitStore(pool, LOGGER, Runnable::run, false, 0, redis::nanoTime);
        when(pool.getResource()).thenAnswer(inv -> {
            redis.advanceMillis(5_001);
            redis.incrementCounter("counter", 600);
            redis.putLock("lock", 900);
            return jedis;
        }).thenReturn(jedis);

        store.resetAccount("counter", 600, "lock", 900).join();

        verify(jedis, never()).del(any(String[].class));
        assertTrue(store.isLocked("lock").join());
        assertEquals(2, store.incrementAndGet("counter", 600).join());
    }

    @Test
    void redisUserWithoutTimePermissionRecoversAndLeavesLocksToExpire() {
        var redis = new FakeRedisServer();
        JedisPool pool = redis.createPool();
        Jedis jedis = pool.getResource();
        var store = new RedisRateLimitStore(pool, LOGGER, Runnable::run, true, 0, redis::nanoTime);
        when(jedis.time()).thenThrow(new JedisAccessControlException("NOPERM TIME"));

        redis.putLock("lock", 900);
        redis.advanceMillis(2_000);
        redis.online.set(false);
        assertTrue(store.resetAccount("counter", 600, "lock", 900).isCompletedExceptionally());
        redis.online.set(true);

        assertTrue(store.isLocked("lock").join());
        assertFalse(store.isDegraded());
        assertEquals(1, store.incrementAndGet("counter", 600).join());
        verify(jedis).time();
    }

    @Test
    void concurrentNewerResetRecordedDuringReconciliationIsNotErased() {
        var redis = new FakeRedisServer();
        JedisPool pool = redis.createPool();
        Jedis jedis = pool.getResource();
        String counterKey = "authsecured:ratelimit:account:race";
        String lockKey = "authsecured:lock:account:race";
        var store = new RedisRateLimitStore(pool, LOGGER, Runnable::run, false, 0, redis::nanoTime);

        // First reset queued during outage at T0.
        redis.online.set(false);
        store.resetAccount(counterKey, 600, lockKey, 900).join();

        // At T0 + 1000ms a lock is written, and during reconciliation's eval() a newer reset at T0 + 2000ms is queued.
        redis.advanceMillis(1_000);
        redis.putLock(lockKey, 900);
        redis.advanceMillis(1_000);
        var injected = new AtomicBoolean(false);
        doAnswer(inv -> {
            if (injected.compareAndSet(false, true)) {
                redis.online.set(false);
                store.resetAccount(counterKey, 600, lockKey, 900).join();
                redis.online.set(true);
            }
            return redis.eval(inv.getArgument(0), inv.getArgument(1), inv.getArgument(2));
        }).when(jedis).eval(anyString(), anyList(), anyList());

        // First recovery reconciles T0 (preserving T0+1000ms lock), but must keep the newer T0+2000ms reset pending.
        redis.advanceMillis(500);
        redis.online.set(true);
        assertTrue(store.isLocked(lockKey).join());
        // Next operation reconciles the newer T0+2000ms reset, which clears the T0+1000ms lock.
        assertFalse(store.isLocked(lockKey).join());
    }
}
