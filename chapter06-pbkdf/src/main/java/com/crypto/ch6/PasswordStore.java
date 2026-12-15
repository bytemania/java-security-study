package com.crypto.ch6;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;

/** Storing a password for logins: only a salted, slow hash is kept, never the password. */
public class PasswordStore {
    static final SecureRandom RANDOM = new SecureRandom();

    /** Returns "argon2id$m$t$p$salt$hash": everything needed to check the password later. */
    static String hash(char[] password) {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        return encode(19 * 1024, 2, 1, salt, argon2(password, salt, 19 * 1024, 2, 1));
    }

    static boolean verify(String stored, char[] password) {
        String[] f = stored.split("\\$");
        int m = Integer.parseInt(f[1]), t = Integer.parseInt(f[2]), p = Integer.parseInt(f[3]);
        byte[] salt = Base64.getDecoder().decode(f[4]), expected = Base64.getDecoder().decode(f[5]);
        // constant-time comparison: the time must not show how many bytes were right
        return MessageDigest.isEqual(expected, argon2(password, salt, m, t, p));
    }

    static byte[] argon2(char[] password, byte[] salt, int memoryKiB, int passes, int lanes) {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13).withSalt(salt)
                .withMemoryAsKB(memoryKiB).withIterations(passes)
                .withParallelism(lanes).build();
        Argon2BytesGenerator g = new Argon2BytesGenerator();
        g.init(params);
        byte[] out = new byte[32];
        g.generateBytes(new String(password).getBytes(StandardCharsets.UTF_8), out);
        return out;
    }

    static String encode(int m, int t, int p, byte[] salt, byte[] hash) {
        Base64.Encoder b = Base64.getEncoder().withoutPadding();
        return "argon2id$" + m + "$" + t + "$" + p + "$" + b.encodeToString(salt) + "$" + b.encodeToString(hash);
    }

    static void main() {
        String stored = hash("correct horse".toCharArray());
        IO.println("stored : " + stored);
        IO.println("right  : " + verify(stored, "correct horse".toCharArray()));
        IO.println("wrong  : " + verify(stored, "wrong horse".toCharArray()));
        IO.println("same pw, new salt: " + !stored.equals(hash("correct horse".toCharArray())));

        // bcrypt keeps the cost, the salt and the hash in one string
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        String bcrypt = OpenBSDBCrypt.generate("correct horse".toCharArray(), salt, 12);
        IO.println("bcrypt : " + bcrypt.substring(0, 7) + "... (" + bcrypt.length() + " chars), check "
                + OpenBSDBCrypt.checkPassword(bcrypt, "correct horse".toCharArray()));
    }
}
