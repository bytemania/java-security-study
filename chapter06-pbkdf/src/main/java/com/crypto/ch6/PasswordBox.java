package com.crypto.ch6;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Password-based encryption: PBKDF2 makes the key, AES-GCM encrypts, and the header is authenticated. */
public class PasswordBox {
    static final SecureRandom RANDOM = new SecureRandom();
    static final int ITERATIONS = 600_000;
    static final int HEADER = 1 + 4 + 16 + 12;          // version, iterations, salt, nonce

    static SecretKey deriveKey(char[] password, byte[] salt, int iterations) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
        } finally {
            spec.clearPassword();                       // wipe the copy held by the spec
        }
    }

    /** Output: version || iterations || salt || nonce || ciphertext || tag. */
    static byte[] encrypt(char[] password, byte[] plain) throws GeneralSecurityException {
        byte[] header = ByteBuffer.allocate(HEADER).put((byte) 1).putInt(ITERATIONS)
                .put(randomBytes(16)).put(randomBytes(12)).array();
        byte[] salt = Arrays.copyOfRange(header, 5, 21);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, deriveKey(password, salt, ITERATIONS),
                new GCMParameterSpec(128, header, 21, 12));
        c.updateAAD(header);                            // the whole header is authenticated
        byte[] body = c.doFinal(plain);
        return ByteBuffer.allocate(HEADER + body.length).put(header).put(body).array();
    }

    static byte[] decrypt(char[] password, byte[] box) throws GeneralSecurityException {
        ByteBuffer in = ByteBuffer.wrap(box);
        if (in.get() != 1) throw new GeneralSecurityException("unknown version");
        int iterations = in.getInt();
        if (iterations < 100_000 || iterations > 10_000_000) throw new GeneralSecurityException("bad cost");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, deriveKey(password, Arrays.copyOfRange(box, 5, 21), iterations),
                new GCMParameterSpec(128, box, 21, 12));
        c.updateAAD(box, 0, HEADER);
        return c.doFinal(box, HEADER, box.length - HEADER);
    }

    static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }

    static void main() throws Exception {
        byte[] box = encrypt("correct horse".toCharArray(), "the launch code".getBytes(StandardCharsets.UTF_8));
        IO.println("box size  : " + box.length + " bytes (33 header + 15 data + 16 tag)");
        IO.println("decrypted : " + new String(decrypt("correct horse".toCharArray(), box), StandardCharsets.UTF_8));
        try {
            decrypt("wrong horse".toCharArray(), box);
        } catch (GeneralSecurityException e) {
            IO.println("wrong pw  : " + e.getClass().getSimpleName());
        }
        box[4] ^= 1;                                    // someone edits the iteration count in the header
        try {
            decrypt("correct horse".toCharArray(), box);
        } catch (GeneralSecurityException e) {
            IO.println("edited hdr: " + e.getClass().getSimpleName());
        }
    }
}
