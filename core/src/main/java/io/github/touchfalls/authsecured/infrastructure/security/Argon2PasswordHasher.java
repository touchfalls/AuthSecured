package io.github.touchfalls.authsecured.infrastructure.security;

import io.github.touchfalls.authsecured.ports.PasswordHasher;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Objects;
import java.util.Arrays;

public final class Argon2PasswordHasher implements PasswordHasher {

    private final int memoryKib;
    private final int iterations;
    private final int parallelism;
    private final int hashLength;
    private final int saltLength;
    private final String dummyHash;
    private final PlatformLogger logger;

    public Argon2PasswordHasher(int memoryKib, int iterations, int parallelism, int hashLength, int saltLength) {
        this(memoryKib, iterations, parallelism, hashLength, saltLength, null);
    }

    public Argon2PasswordHasher(int memoryKib, int iterations, int parallelism,
                                int hashLength, int saltLength, PlatformLogger logger) {
        this.memoryKib = memoryKib;
        this.iterations = iterations;
        this.parallelism = parallelism;
        this.hashLength = hashLength;
        this.saltLength = saltLength;
        this.logger = logger;
        this.dummyHash = hash("dummyPassword123".toCharArray());
    }

    public Argon2PasswordHasher() {
        this(65536, 3, 2, 32, 16);
    }

    @Override
    public String hash(char[] password) {
        Objects.requireNonNull(password, "Password cannot be null");
        byte[] salt = SecureRandomProvider.generateSalt(saltLength);
        byte[] hash = generateArgon2idHash(password, salt, memoryKib, iterations, parallelism, hashLength);

        Base64.Encoder encoder = Base64.getEncoder().withoutPadding();
        return String.format("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
                memoryKib, iterations, parallelism,
                encoder.encodeToString(salt),
                encoder.encodeToString(hash));
    }

    @Override
    public boolean verify(char[] password, String encodedHash) {
        if (password == null || encodedHash == null) return false;
        if (encodedHash.startsWith("$argon2id$") || encodedHash.startsWith("$argon2i$")) {
            return verifyArgon2(password, encodedHash);
        }
        if (isSupportedBcrypt(encodedHash)) {
            return OpenBSDBCrypt.checkPassword(encodedHash, password);
        }
        return false;
    }

    private record ParsedArgon2(int type, int memoryKib, int iterations, int parallelism,
                                byte[] salt, byte[] expectedHash) {}

    private boolean verifyArgon2(char[] password, String encodedHash) {
        ParsedArgon2 parsed = parseArgon2(encodedHash, logger);
        if (parsed == null) return false;
        byte[] computedHash = generateArgon2Hash(parsed.type(), password, parsed.salt(),
                parsed.memoryKib(), parsed.iterations(), parsed.parallelism(), parsed.expectedHash().length);
        try {
            return MessageDigest.isEqual(computedHash, parsed.expectedHash());
        } finally {
            Arrays.fill(computedHash, (byte) 0);
        }
    }

    private static final int MAX_IMPORT_MEMORY_KIB = 262_144;

    /** True when the hash can be verified by this hasher (Argon2id, legacy Argon2i or BCrypt). */
    public static boolean isSupportedHash(String encodedHash) {
        if (encodedHash == null) return false;
        return isSupportedBcrypt(encodedHash) || parseArgon2(encodedHash, null) != null;
    }

    /** Caps imported external hashes at 256 MiB so untrusted dumps cannot trigger 1 GiB/worker logins. */
    public static boolean isSupportedImportHash(String encodedHash) {
        if (encodedHash == null) return false;
        if (isSupportedBcrypt(encodedHash)) return true;
        ParsedArgon2 parsed = parseArgon2(encodedHash, null);
        return parsed != null && parsed.memoryKib() <= MAX_IMPORT_MEMORY_KIB;
    }

    private static ParsedArgon2 parseArgon2(String encodedHash, PlatformLogger logger) {
        if (encodedHash.length() > 512) return malformed(logger, "excessive length");
        try {
            String[] parts = encodedHash.split("\\$", -1);
            int type = switch (parts.length == 6 && parts[0].isEmpty() ? parts[1] : "") {
                case "argon2id" -> Argon2Parameters.ARGON2_id;
                case "argon2i" -> Argon2Parameters.ARGON2_i;
                default -> -1;
            };
            if (type < 0 || !parts[2].equals("v=19")) return malformed(logger, "invalid format or version");

            String[] params = parts[3].split(",");
            if (params.length != 3 || !params[0].startsWith("m=")
                    || !params[1].startsWith("t=") || !params[2].startsWith("p=")) {
                return malformed(logger, "invalid cost format");
            }
            int m = Integer.parseInt(params[0].substring(2));
            int t = Integer.parseInt(params[1].substring(2));
            int p = Integer.parseInt(params[2].substring(2));
            if (m < 8 || m > 1_048_576 || t < 1 || t > 20 || p < 1 || p > 16) {
                return malformed(logger, "cost outside supported bounds");
            }
            if (parts[4].length() > 88 || parts[5].length() > 88) {
                return malformed(logger, "salt or hash length outside supported bounds");
            }

            Base64.Decoder decoder = Base64.getDecoder();
            byte[] salt = decoder.decode(parts[4]);
            byte[] expectedHash = decoder.decode(parts[5]);
            if (salt.length < 8 || salt.length > 64 || expectedHash.length < 16 || expectedHash.length > 64) {
                return malformed(logger, "salt or hash length outside supported bounds");
            }
            return new ParsedArgon2(type, m, t, p, salt, expectedHash);
        } catch (IllegalArgumentException exception) {
            return malformed(logger, "invalid encoding or numeric cost");
        }
    }

    private static boolean isSupportedBcrypt(String encodedHash) {
        if (encodedHash.length() != 60 || !encodedHash.matches("\\$2[aby]\\$[0-9]{2}\\$[./A-Za-z0-9]{53}")) {
            return false;
        }
        int cost = Integer.parseInt(encodedHash.substring(4, 6));
        return cost >= 4 && cost <= 16;
    }

    /**
     * A hash needs replacing when it uses a legacy algorithm (Argon2i/BCrypt) or when its
     * Argon2id cost, salt or output size differs from the configured values. Malformed hashes
     * are left to {@link #verify}, which rejects them.
     */
    @Override
    public boolean needsRehash(String encodedHash) {
        if (encodedHash == null) return false;
        if (isSupportedBcrypt(encodedHash)) return true;
        ParsedArgon2 parsed = parseArgon2(encodedHash, null);
        if (parsed == null) return false;
        return parsed.type() != Argon2Parameters.ARGON2_id
                || parsed.memoryKib() != memoryKib
                || parsed.iterations() != iterations
                || parsed.parallelism() != parallelism
                || parsed.salt().length != saltLength
                || parsed.expectedHash().length != hashLength;
    }

    private static ParsedArgon2 malformed(PlatformLogger logger, String reason) {
        if (logger != null) logger.warning("Stored Argon2 hash rejected: " + reason + ". Hash details are hidden.");
        return null;
    }

    @Override
    public String getDummyHash() {
        return dummyHash;
    }

    private byte[] generateArgon2idHash(char[] password, byte[] salt, int memoryKib, int iterations, int parallelism, int hashLen) {
        return generateArgon2Hash(Argon2Parameters.ARGON2_id, password, salt, memoryKib, iterations, parallelism, hashLen);
    }

    private byte[] generateArgon2Hash(int type, char[] password, byte[] salt, int memoryKib, int iterations, int parallelism, int hashLen) {
        byte[] passwordBytes = charToByteArray(password);
        try {
            Argon2Parameters.Builder builder = new Argon2Parameters.Builder(type)
                    .withMemoryAsKB(memoryKib)
                    .withIterations(iterations)
                    .withParallelism(parallelism)
                    .withSalt(salt);

            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(builder.build());

            byte[] result = new byte[hashLen];
            generator.generateBytes(passwordBytes, result, 0, result.length);
            return result;
        } finally {
            java.util.Arrays.fill(passwordBytes, (byte) 0);
        }
    }

    private byte[] charToByteArray(char[] chars) {
        ByteBuffer byteBuffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        try {
            byte[] bytes = new byte[byteBuffer.remaining()];
            byteBuffer.get(bytes);
            return bytes;
        } finally {
            byteBuffer.clear();
            while (byteBuffer.hasRemaining()) byteBuffer.put((byte) 0);
        }
    }
}
