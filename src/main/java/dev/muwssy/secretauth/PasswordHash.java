package dev.muwssy.secretauth;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

final class PasswordHash {
    static final int ITERATIONS = 600_000;
    private static final SecureRandom RANDOM = new SecureRandom();

    static String create(char[] password) throws GeneralSecurityException {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        byte[] hash = derive(password, salt, ITERATIONS);
        try {
            return ITERATIONS + ":" + Base64.getEncoder().encodeToString(salt)
                    + ":" + Base64.getEncoder().encodeToString(hash);
        } finally {
            Arrays.fill(hash, (byte) 0);
        }
    }

    static boolean verify(char[] password, String encoded) throws GeneralSecurityException {
        Parts p = parse(encoded);
        byte[] actual = derive(password, p.salt, p.iterations);
        try {
            return MessageDigest.isEqual(p.hash, actual);
        } finally {
            Arrays.fill(actual, (byte) 0);
        }
    }

    static void validate(String encoded) { parse(encoded); }

    private static byte[] derive(char[] password, byte[] salt, int iterations) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    private static Parts parse(String encoded) {
        String[] fields = encoded.split(":", -1);
        if (fields.length != 3) throw new IllegalArgumentException("Invalid password hash.");
        int iterations = Integer.parseInt(fields[0]);
        byte[] salt = Base64.getDecoder().decode(fields[1]);
        byte[] hash = Base64.getDecoder().decode(fields[2]);
        if (iterations < 100_000 || iterations > 2_000_000 || salt.length != 16 || hash.length != 32)
            throw new IllegalArgumentException("Invalid password hash parameters.");
        return new Parts(iterations, salt, hash);
    }

    private record Parts(int iterations, byte[] salt, byte[] hash) {}
}
