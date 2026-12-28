package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.infrastructure.security.Argon2PasswordHasher;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class Argon2PasswordHasherTest {

    @Test
    void testHashAndVerify() {
        // Low memory and iteration settings for fast test execution
        Argon2PasswordHasher hasher = new Argon2PasswordHasher(1024, 1, 1, 16, 8);

        char[] password = "MySecretPassword123!".toCharArray();
        String hash = hasher.hash(password);

        assertNotNull(hash);
        assertTrue(hash.startsWith("$argon2id$"));

        assertTrue(hasher.verify(password, hash));
        assertFalse(hasher.verify("WrongPassword".toCharArray(), hash));
    }

    @Test
    void rejectsHostileOrCorruptStoredCostsBeforeAllocatingMemory() {
        PlatformLogger logger = org.mockito.Mockito.mock(PlatformLogger.class);
        Argon2PasswordHasher hasher = new Argon2PasswordHasher(1024, 1, 1, 16, 8, logger);
        String hash = hasher.hash("correct-password".toCharArray());
        assertFalse(hasher.verify("correct-password".toCharArray(),
                hash.replace("m=1024", "m=999999999")));
        assertFalse(hasher.verify("correct-password".toCharArray(),
                hash.replace("t=1", "t=21")));
        assertFalse(hasher.verify("correct-password".toCharArray(),
                hash.replace("p=1", "p=0")));
        assertFalse(hasher.verify("correct-password".toCharArray(),
                hash.replace("m=1024", "m=broken")));
        org.mockito.Mockito.verify(logger, org.mockito.Mockito.atLeastOnce())
                .warning(org.mockito.ArgumentMatchers.contains("Stored Argon2 hash rejected"));
    }

    @Test
    void verifiesUnicodePasswordAfterUtf8BufferIsCleared() {
        Argon2PasswordHasher hasher = new Argon2PasswordHasher(1024, 1, 1, 16, 8);
        char[] password = "Пароль-秘密-123".toCharArray();
        assertTrue(hasher.verify(password, hasher.hash(password)));
    }

    @Test
    void verifiesMigratedBcryptAndArgon2iHashesAndMarksThemForRehash() {
        Argon2PasswordHasher hasher = new Argon2PasswordHasher(1024, 1, 1, 16, 8);
        char[] password = "EasyAuthPassword42".toCharArray();

        String bcrypt = org.bouncycastle.crypto.generators.OpenBSDBCrypt.generate("2b", password, new byte[16], 4);
        assertTrue(Argon2PasswordHasher.isSupportedHash(bcrypt));
        assertTrue(hasher.verify(password, bcrypt));
        assertFalse(hasher.verify("wrong-password".toCharArray(), bcrypt));
        assertTrue(hasher.needsRehash(bcrypt));
        // Hostile BCrypt cost must be rejected before running.
        assertFalse(hasher.verify(password, bcrypt.replace("$2b$04$", "$2b$31$")));

        byte[] salt = new byte[16];
        org.bouncycastle.crypto.generators.Argon2BytesGenerator gen = new org.bouncycastle.crypto.generators.Argon2BytesGenerator();
        gen.init(new org.bouncycastle.crypto.params.Argon2Parameters.Builder(org.bouncycastle.crypto.params.Argon2Parameters.ARGON2_i)
                .withMemoryAsKB(1024).withIterations(1).withParallelism(1).withSalt(salt).build());
        byte[] raw = new byte[32];
        gen.generateBytes("EasyAuthPassword42".getBytes(java.nio.charset.StandardCharsets.UTF_8), raw);
        java.util.Base64.Encoder b64 = java.util.Base64.getEncoder().withoutPadding();
        String argon2i = "$argon2i$v=19$m=1024,t=1,p=1$" + b64.encodeToString(salt) + "$" + b64.encodeToString(raw);
        assertTrue(Argon2PasswordHasher.isSupportedHash(argon2i));
        assertTrue(Argon2PasswordHasher.isSupportedImportHash(argon2i));
        assertTrue(hasher.verify(password, argon2i));
        assertFalse(hasher.verify("wrong-password".toCharArray(), argon2i));
        assertTrue(hasher.needsRehash(argon2i));

        // Existing AuthSecured hashes up to 1 GiB stay verifiable, while external imports cap at 256 MiB.
        String oneGibHash = argon2i.replace("m=1024", "m=1048576");
        assertTrue(Argon2PasswordHasher.isSupportedHash(oneGibHash));
        assertFalse(Argon2PasswordHasher.isSupportedImportHash(oneGibHash));
    }
}
