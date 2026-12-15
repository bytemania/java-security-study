package com.crypto.ch5;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** The modern alternative: a record, an explicit encoding, AES-GCM, and the type and version as AAD. */
public class SealedAlternative {
    record Payment(String to, long cents) {
        // An explicit format with fixed fields. In a real project use JSON or Protocol Buffers here.
        byte[] encode() throws IOException {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (DataOutputStream out = new DataOutputStream(bytes)) {
                out.writeUTF(to);
                out.writeLong(cents);
            }
            return bytes.toByteArray();
        }

        static Payment decode(byte[] data) throws IOException {
            try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
                return new Payment(in.readUTF(), in.readLong());
            }
        }
    }

    static final SecureRandom RANDOM = new SecureRandom();

    /** Returns nonce || ciphertext || tag. */
    static byte[] seal(SecretKey key, byte[] plain, String context) throws GeneralSecurityException {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        c.updateAAD(context.getBytes(StandardCharsets.UTF_8));
        byte[] body = c.doFinal(plain);
        byte[] out = Arrays.copyOf(nonce, 12 + body.length);
        System.arraycopy(body, 0, out, 12, body.length);
        return out;
    }

    static byte[] open(SecretKey key, byte[] blob, String context) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, blob, 0, 12));
        c.updateAAD(context.getBytes(StandardCharsets.UTF_8));
        return c.doFinal(blob, 12, blob.length - 12);
    }

    static void main() throws Exception {
        byte[] blob = seal(Demo.KEY, new Payment("alice", 10_000).encode(), "payment/v1");
        IO.println("stored bytes: " + blob.length + " (12 nonce + 15 data + 16 tag)");

        // Opening is plain decryption: no class is created before the tag has been checked
        IO.println("opened: " + Payment.decode(open(Demo.KEY, blob, "payment/v1")));

        try {
            open(Demo.KEY, blob, "payment/v2");
        } catch (GeneralSecurityException e) {
            IO.println("wrong context: " + e.getClass().getSimpleName());
        }
        blob[20] ^= 1;
        try {
            open(Demo.KEY, blob, "payment/v1");
        } catch (GeneralSecurityException e) {
            IO.println("damaged data: " + e.getClass().getSimpleName());
        }
    }
}
