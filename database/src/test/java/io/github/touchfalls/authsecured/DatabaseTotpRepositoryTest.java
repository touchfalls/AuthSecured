package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.domain.account.Account;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseManager;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseTotpRepository;
import io.github.touchfalls.authsecured.infrastructure.database.DatabaseAccountRepository;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class DatabaseTotpRepositoryTest {

    private static final PlatformLogger LOGGER = new PlatformLogger() {
        @Override public void info(String message) { }
        @Override public void warning(String message) { }
        @Override public void severe(String message) { }
    };

    private DatabaseManager database;
    private DatabaseTotpRepository totp;
    private Long accountId;

    @BeforeEach
    void setUp(@TempDir Path directory) {
        database = new DatabaseManager(LOGGER, "sqlite", "", 0, "", "", "",
                directory.resolve("totp.db").toString(), 2);
        totp = new DatabaseTotpRepository(database.getDataSource(), database.getDbExecutor(), false);
        accountId = new DatabaseAccountRepository(database)
                .save(Account.createNew(UUID.randomUUID(), "TotpUser", "totpuser", "hash"), null).join().getId();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void pendingSecretIsEnabledOnceAndThenReadBack() {
        assertTrue(totp.find(accountId).join().isEmpty());
        assertFalse(totp.enable(accountId, new byte[]{1, 2, 3}, 5, List.of("a")).join(), "nothing to enable yet");

        totp.savePending(accountId, new byte[]{1, 2, 3}).join();
        var pending = totp.find(accountId).join().orElseThrow();
        assertFalse(pending.enabled());
        assertArrayEquals(new byte[]{1, 2, 3}, pending.encryptedSecret());

        assertTrue(totp.enable(accountId, new byte[]{1, 2, 3}, 5, List.of("h1", "h2")).join());
        assertFalse(totp.enable(accountId, new byte[]{1, 2, 3}, 6, List.of("x")).join(), "already enabled");
        var enabled = totp.find(accountId).join().orElseThrow();
        assertTrue(enabled.enabled());
        assertEquals(5, enabled.lastStep());
        assertEquals(List.of("h1", "h2"), enabled.backupCodeHashes());
    }

    @Test
    void aStepAndABackupCodeWorkOnlyOnce() {
        totp.savePending(accountId, new byte[]{1}).join();
        totp.enable(accountId, new byte[]{1}, 5, List.of("h1", "h2")).join();

        assertFalse(totp.useStep(accountId, new byte[]{1}, 5).join());
        assertFalse(totp.useStep(accountId, new byte[]{1}, 4).join());
        assertTrue(totp.useStep(accountId, new byte[]{1}, 6).join());
        assertFalse(totp.useStep(accountId, new byte[]{1}, 6).join());

        assertTrue(totp.consumeBackupCode(accountId, "h1").join());
        assertFalse(totp.consumeBackupCode(accountId, "h1").join());
        assertFalse(totp.consumeBackupCode(accountId, "nope").join());
        assertEquals(List.of("h2"), totp.find(accountId).join().orElseThrow().backupCodeHashes());
    }

    @Test
    void replaceBackupCodesAdvancesStepAndInvalidatesOldCodes() {
        assertFalse(totp.replaceBackupCodes(accountId, new byte[]{1}, 5, List.of("n1")).join(), "disabled account cannot regenerate");

        totp.savePending(accountId, new byte[]{1}).join();
        totp.enable(accountId, new byte[]{1}, 5, List.of("old1", "old2")).join();

        assertFalse(totp.replaceBackupCodes(accountId, new byte[]{1}, 5, List.of("n1")).join(), "cannot replay step");
        assertTrue(totp.replaceBackupCodes(accountId, new byte[]{1}, 6, List.of("new1", "new2", "new3")).join());
        assertFalse(totp.consumeBackupCode(accountId, "old1").join());
        assertEquals(List.of("new1", "new2", "new3"), totp.find(accountId).join().orElseThrow().backupCodeHashes());
        assertEquals(6, totp.find(accountId).join().orElseThrow().lastStep());
    }

    @Test
    void disableForgetsEverything() {
        totp.savePending(accountId, new byte[]{1}).join();
        totp.enable(accountId, new byte[]{1}, 5, List.of("h1")).join();

        totp.disable(accountId).join();

        assertTrue(totp.find(accountId).join().isEmpty());
    }

    @Test
    void concurrentWritesPreserveEnabledSecretAndConsumeEachBackupOnce() {
        var accounts = new DatabaseAccountRepository(database);
        assertTrue(totp.savePending(accountId, new byte[]{1}).join());
        var codes = java.util.stream.IntStream.range(0, 40).mapToObj(Integer::toString).toList();
        assertTrue(totp.enable(accountId, new byte[]{1}, 1, codes).join());
        assertFalse(totp.savePending(accountId, new byte[]{2}).join());
        var writes = new java.util.ArrayList<java.util.concurrent.CompletableFuture<?>>();
        for (String code : codes) {
            writes.add(accounts.exchangeLastLoginIpHash(accountId, new byte[]{1}));
            writes.add(totp.consumeBackupCode(accountId, code).thenAccept(used -> assertTrue(used)));
        }
        writes.forEach(java.util.concurrent.CompletableFuture::join);
        assertTrue(totp.find(accountId).join().orElseThrow().backupCodeHashes().isEmpty());
        assertTrue(totp.disable(accountId).join());
        assertFalse(totp.useStep(accountId, new byte[]{1}, 2).join());
        assertFalse(totp.disable(accountId).join());
    }

    @Test
    void anotherServerReplacingTheSecretInvalidatesEarlierChecks() {
        byte[] old = {1};
        byte[] current = {2};
        assertTrue(totp.savePending(accountId, old).join());
        assertTrue(totp.savePending(accountId, current).join());
        assertFalse(totp.enable(accountId, old, 5, List.of("old")).join());
        assertTrue(totp.enable(accountId, current, 5, List.of("new")).join());
        assertFalse(totp.useStep(accountId, old, 6).join());
        assertFalse(totp.replaceBackupCodes(accountId, old, 6, List.of("old")).join());
        assertTrue(totp.useStep(accountId, current, 6).join());
    }
}
