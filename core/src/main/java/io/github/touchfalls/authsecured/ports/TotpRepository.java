package io.github.touchfalls.authsecured.ports;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/** Authenticator (TOTP) state of an account. The secret is stored encrypted, backup codes only as hashes. */
public interface TotpRepository {

    /** {@code enabled} is false while a secret is set up but not yet confirmed with a code. */
    record State(byte[] encryptedSecret, boolean enabled, long lastStep, List<String> backupCodeHashes) { }

    /** Empty when the account never started setting up an authenticator. */
    CompletableFuture<Optional<State>> find(Long accountId);

    /** Stores a new, not yet enabled secret, replacing an earlier unconfirmed one. */
    CompletableFuture<Boolean> savePending(Long accountId, byte[] encryptedSecret);

    /** Only enables the pending secret verified by the caller, even if another server replaced it. */
    CompletableFuture<Boolean> enable(Long accountId, byte[] expectedSecret, long usedStep, List<String> backupCodeHashes);

    /** Remembers {@code step} as used. False when this step or a later one was already used. */
    CompletableFuture<Boolean> useStep(Long accountId, byte[] expectedSecret, long step);

    /** Removes one backup code. False when the account does not have it, so a code works once. */
    CompletableFuture<Boolean> consumeBackupCode(Long accountId, String hash);

    /** Replaces backup codes and marks {@code step} as used. False when 2FA is off or {@code step} was already used. */
    CompletableFuture<Boolean> replaceBackupCodes(Long accountId, byte[] expectedSecret, long step, List<String> backupCodeHashes);

    CompletableFuture<Boolean> disable(Long accountId);
}
