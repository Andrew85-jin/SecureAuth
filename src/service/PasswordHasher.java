package service;

import model.PasswordRecord;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

public final class PasswordHasher {

    public static final int MEMORY_KIB = 65536;
    public static final int ITERATIONS = 5;
    public static final int PARALLELISM = 4;

    private final SecureRandom random = new SecureRandom();

    public PasswordRecord hash(char[] password) {
        requirePassword(password);
        byte[] salt = new byte[PasswordRecord.SALT_BYTES];
        random.nextBytes(salt);
        return new PasswordRecord(salt, hash(password, salt));
    }

    public boolean verify(char[] password, PasswordRecord record) {
        if (password == null || record == null) return false;
        byte[] actual = hash(password, record.salt());
        return MessageDigest.isEqual(actual, record.hash());
    }

    public static byte[] hash(char[] password, byte[] salt) {
        requirePassword(password);
        if (salt == null || salt.length != PasswordRecord.SALT_BYTES) {
            throw new IllegalArgumentException("сіль має бути " + PasswordRecord.SALT_BYTES + " байт");
        }

        byte[] bytes = utf8(password);
        try {
            Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withSalt(salt)
                    .withParallelism(PARALLELISM)
                    .withMemoryAsKB(MEMORY_KIB)
                    .withIterations(ITERATIONS)
                    .build();

            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(params);

            byte[] out = new byte[PasswordRecord.HASH_BYTES];
            generator.generateBytes(bytes, out);
            return out;
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static byte[] utf8(char[] password) {
        ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        return bytes;
    }

    private static void requirePassword(char[] password) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("пароль не може бути порожнім");
        }
    }
}
