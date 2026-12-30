package io.github.touchfalls.authsecured.ports;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/** Authenticator (TOTP) state of an account. The secret is stored encrypted, backup codes only as hashes. */
public interface TotpRepository {

    /** {@code enabled} is false while a secret is set up but not yet confirmed with a code. */
    record State(byte[] encryptedSecret, boolean enabled, long lastStep, List<String> backupCodeHashes) { }

    /** Empty when the account never started setting up an authenticator. */
    CompletableFuture<Optional<State>> find(Long accountId);

    /** Replaces an unconfirmed secret only while the expected draft and password revision remain active. */
    CompletableFuture<Boolean> savePending(Long accountId, byte[] expectedPreviousSecret,
                                           byte[] encryptedSecret, Instant passwordChangedAt);

    /** Only enables the pending secret verified by the caller under the same credential revision. */
    CompletableFuture<Boolean> enable(Long accountId, byte[] expectedSecret, Instant passwordChangedAt,
                                      long usedStep, List<String> backupCodeHashes);

    /** Remembers {@code step} as used under the same secret and credential revision. */
    CompletableFuture<Boolean> useStep(Long accountId, byte[] expectedSecret, Instant passwordChangedAt, long step);

    /** Removes one backup code only while the expected secret and credential revision stay active. */
    CompletableFuture<Boolean> consumeBackupCode(Long accountId, byte[] expectedSecret,
                                                 Instant passwordChangedAt, String hash);

    /** Replaces backup codes and marks {@code step} as used under the same secret and credential revision. */
    CompletableFuture<Boolean> replaceBackupCodes(Long accountId, byte[] expectedSecret, Instant passwordChangedAt,
                                                  long step, List<String> backupCodeHashes);

    /** Only disables the enabled secret verified by the caller under the same credential revision. */
    CompletableFuture<Boolean> disable(Long accountId, byte[] expectedSecret, Instant passwordChangedAt);
}
