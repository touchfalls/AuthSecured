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
import java.time.Instant;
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
    private Instant passwordChangedAt;

    @BeforeEach
    void setUp(@TempDir Path directory) {
        database = new DatabaseManager(LOGGER, "sqlite", "", 0, "", "", "",
                directory.resolve("totp.db").toString(), 2);
        totp = new DatabaseTotpRepository(database.getDataSource(), database.getDbExecutor(), false);
        Account account = new DatabaseAccountRepository(database)
                .save(Account.createNew(UUID.randomUUID(), "TotpUser", "totpuser", "hash"), null).join();
        accountId = account.getId();
        passwordChangedAt = account.getPasswordChangedAt();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void pendingSecretIsEnabledOnceAndThenReadBack() {
        assertTrue(totp.find(accountId).join().isEmpty());
        assertFalse(totp.enable(accountId, new byte[]{1, 2, 3}, passwordChangedAt, 5, List.of("a")).join(), "nothing to enable yet");

        assertTrue(totp.savePending(accountId, null, new byte[]{1, 2, 3}, passwordChangedAt).join());
        var pending = totp.find(accountId).join().orElseThrow();
        assertFalse(pending.enabled());
        assertArrayEquals(new byte[]{1, 2, 3}, pending.encryptedSecret());

        assertTrue(totp.enable(accountId, new byte[]{1, 2, 3}, passwordChangedAt, 5, List.of("h1", "h2")).join());
        assertFalse(totp.enable(accountId, new byte[]{1, 2, 3}, passwordChangedAt, 6, List.of("x")).join(), "already enabled");
        var enabled = totp.find(accountId).join().orElseThrow();
        assertTrue(enabled.enabled());
        assertEquals(5, enabled.lastStep());
        assertEquals(List.of("h1", "h2"), enabled.backupCodeHashes());
    }

    @Test
    void aStepAndABackupCodeWorkOnlyOnce() {
        assertTrue(totp.savePending(accountId, null, new byte[]{1}, passwordChangedAt).join());
        assertTrue(totp.enable(accountId, new byte[]{1}, passwordChangedAt, 5, List.of("h1", "h2")).join());

        assertFalse(totp.useStep(accountId, new byte[]{1}, passwordChangedAt, 5).join());
        assertFalse(totp.useStep(accountId, new byte[]{1}, passwordChangedAt, 4).join());
        assertTrue(totp.useStep(accountId, new byte[]{1}, passwordChangedAt, 6).join());
        assertFalse(totp.useStep(accountId, new byte[]{1}, passwordChangedAt, 6).join());

        assertTrue(totp.consumeBackupCode(accountId, new byte[]{1}, passwordChangedAt, "h1").join());
        assertFalse(totp.consumeBackupCode(accountId, new byte[]{1}, passwordChangedAt, "h1").join());
        assertFalse(totp.consumeBackupCode(accountId, new byte[]{1}, passwordChangedAt, "nope").join());
        assertEquals(List.of("h2"), totp.find(accountId).join().orElseThrow().backupCodeHashes());
    }

    @Test
    void replaceBackupCodesAdvancesStepAndInvalidatesOldCodes() {
        assertFalse(totp.replaceBackupCodes(accountId, new byte[]{1}, passwordChangedAt, 5, List.of("n1")).join(),
                "disabled account cannot regenerate");

        assertTrue(totp.savePending(accountId, null, new byte[]{1}, passwordChangedAt).join());
        assertTrue(totp.enable(accountId, new byte[]{1}, passwordChangedAt, 5, List.of("old1", "old2")).join());

        assertFalse(totp.replaceBackupCodes(accountId, new byte[]{1}, passwordChangedAt, 5, List.of("n1")).join(),
                "cannot replay step");
        assertTrue(totp.replaceBackupCodes(accountId, new byte[]{1}, passwordChangedAt, 6, List.of("new1", "new2", "new3")).join());
        assertFalse(totp.consumeBackupCode(accountId, new byte[]{1}, passwordChangedAt, "old1").join());
        assertEquals(List.of("new1", "new2", "new3"), totp.find(accountId).join().orElseThrow().backupCodeHashes());
        assertEquals(6, totp.find(accountId).join().orElseThrow().lastStep());
    }

    @Test
    void disableForgetsEverything() {
        assertTrue(totp.savePending(accountId, null, new byte[]{1}, passwordChangedAt).join());
        assertTrue(totp.enable(accountId, new byte[]{1}, passwordChangedAt, 5, List.of("h1")).join());

        assertTrue(totp.disable(accountId, new byte[]{1}, passwordChangedAt).join());

        assertTrue(totp.find(accountId).join().isEmpty());
    }

    @Test
    void concurrentWritesPreserveEnabledSecretAndConsumeEachBackupOnce() {
        var accounts = new DatabaseAccountRepository(database);
        assertTrue(totp.savePending(accountId, null, new byte[]{1}, passwordChangedAt).join());
        var codes = java.util.stream.IntStream.range(0, 40).mapToObj(Integer::toString).toList();
        assertTrue(totp.enable(accountId, new byte[]{1}, passwordChangedAt, 1, codes).join());
        assertFalse(totp.savePending(accountId, new byte[]{1}, new byte[]{2}, passwordChangedAt).join());
        var writes = new java.util.ArrayList<java.util.concurrent.CompletableFuture<?>>();
        for (String code : codes) {
            writes.add(accounts.exchangeLastLoginIpHash(accountId, new byte[]{1}));
            writes.add(totp.consumeBackupCode(accountId, new byte[]{1}, passwordChangedAt, code)
                    .thenAccept(used -> assertTrue(used)));
        }
        writes.forEach(java.util.concurrent.CompletableFuture::join);
        assertTrue(totp.find(accountId).join().orElseThrow().backupCodeHashes().isEmpty());
        assertTrue(totp.disable(accountId, new byte[]{1}, passwordChangedAt).join());
        assertFalse(totp.useStep(accountId, new byte[]{1}, passwordChangedAt, 2).join());
        assertFalse(totp.disable(accountId, new byte[]{1}, passwordChangedAt).join());
    }

    @Test
    void anotherServerReplacingTheSecretInvalidatesEarlierChecks() {
        byte[] old = {1};
        byte[] current = {2};
        assertTrue(totp.savePending(accountId, null, old, passwordChangedAt).join());
        // A stale request that still expected null cannot overwrite the existing pending draft.
        assertFalse(totp.savePending(accountId, null, new byte[]{3}, passwordChangedAt).join());
        assertArrayEquals(old, totp.find(accountId).join().orElseThrow().encryptedSecret());
        // An explicit replacement matching the observed draft succeeds.
        assertTrue(totp.savePending(accountId, old, current, passwordChangedAt).join());
        assertFalse(totp.enable(accountId, old, passwordChangedAt, 5, List.of("old")).join());
        assertTrue(totp.enable(accountId, current, passwordChangedAt, 5, List.of("new")).join());
        assertFalse(totp.useStep(accountId, old, passwordChangedAt, 6).join());
        assertFalse(totp.consumeBackupCode(accountId, old, passwordChangedAt, "new").join());
        assertFalse(totp.replaceBackupCodes(accountId, old, passwordChangedAt, 6, List.of("old")).join());
        assertFalse(totp.disable(accountId, old, passwordChangedAt).join());
        assertTrue(totp.useStep(accountId, current, passwordChangedAt, 6).join());
    }

    @Test
    void passwordResetAndPasswordChangeInvalidateAllStaleTwoFactorMutations() {
        var accounts = new DatabaseAccountRepository(database);
        byte[] secret = {1};
        assertTrue(totp.savePending(accountId, null, secret, passwordChangedAt).join());

        // Normal password change advances password_changed_at without wiping pending secret; stale enable must fail.
        Instant changedAt = passwordChangedAt.plusSeconds(1);
        assertTrue(accounts.updatePasswordHash(accountId, "hash", "hash2", changedAt, null).join().updated());
        assertFalse(totp.enable(accountId, secret, passwordChangedAt, 5, List.of("b1")).join());
        assertTrue(totp.enable(accountId, secret, changedAt, 5, List.of("b1")).join());

        // Another password change invalidates stale useStep, consumeBackupCode, replaceBackupCodes, and disable.
        Instant changedAgainAt = changedAt.plusSeconds(1);
        assertTrue(accounts.updatePasswordHash(accountId, "hash2", "hash3", changedAgainAt, null).join().updated());
        assertFalse(totp.useStep(accountId, secret, changedAt, 6).join());
        assertFalse(totp.consumeBackupCode(accountId, secret, changedAt, "b1").join());
        assertFalse(totp.replaceBackupCodes(accountId, secret, changedAt, 6, List.of("b2")).join());
        assertFalse(totp.disable(accountId, secret, changedAt).join());
        assertEquals(List.of("b1"), totp.find(accountId).join().orElseThrow().backupCodeHashes());

        // Admin reset clears 2FA and requires password change; neither old nor reset revision can save a draft.
        Instant resetAt = changedAgainAt.plusSeconds(1);
        assertTrue(accounts.updatePasswordHash(accountId, "hash3", "temporary", resetAt, resetAt.plusSeconds(60))
                .join().updated());
        assertTrue(totp.find(accountId).join().isEmpty());
        assertFalse(totp.savePending(accountId, null, secret, resetAt).join());

        Instant recoveredAt = resetAt.plusSeconds(1);
        assertTrue(accounts.updatePasswordHash(accountId, "temporary", "new", recoveredAt, null).join().updated());
        assertFalse(totp.savePending(accountId, null, secret, passwordChangedAt).join());
        assertTrue(totp.find(accountId).join().isEmpty());
        assertTrue(totp.savePending(accountId, null, secret, recoveredAt).join());
    }
}
