package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

/** A Lamport one-time signature built from SHA-256, and a forgery after reuse. */
public class LamportSignature {
    static final int BITS = 256;                 // one pair of secrets per digest bit
    static final SecureRandom RANDOM = new SecureRandom();

    static void main() throws Exception {
        // Key generation: two random 32-byte secrets per bit; the public key holds
        // their hashes
        byte[][][] secret = new byte[BITS][2][32];
        byte[][][] pub = new byte[BITS][2][];
        for (int i = 0; i < BITS; i++) {
            for (int b = 0; b < 2; b++) {
                RANDOM.nextBytes(secret[i][b]);
                pub[i][b] = sha256(secret[i][b]);
            }
        }
        IO.println("Public key: " + BITS * 2 * 32 + " bytes, signature: "
                + BITS * 32 + " bytes");

        byte[] message = utf8("Pay Bob 10 euros");
        byte[][] sig = sign(secret, message);
        IO.println("Signature verifies:        " + verify(pub, message, sig));
        IO.println("Same signature, other msg: "
                + verify(pub, utf8("Pay Bob 1000 euros"), sig));

        // Misuse: sign 8 messages with the same key; an attacker keeps every secret
        byte[][][] seen = new byte[BITS][2][];
        for (int m = 1; m <= 8; m++) {
            byte[] msg = utf8("Message " + m);
            byte[] digest = sha256(msg);
            byte[][] s = sign(secret, msg);
            for (int i = 0; i < BITS; i++) {
                seen[i][bit(digest, i)] = s[i];
            }
        }
        int both = 0;
        for (int i = 0; i < BITS; i++) {
            both += (seen[i][0] != null && seen[i][1] != null) ? 1 : 0;
        }
        IO.println("Bits with both secrets known: " + both + " of " + BITS);

        // Forgery: try messages until every bit of the digest has a known secret
        for (int tries = 1; ; tries++) {
            byte[] forged = utf8("Pay Eve 1000 euros, reference " + tries);
            byte[] digest = sha256(forged);
            byte[][] s = new byte[BITS][];
            boolean complete = true;
            for (int i = 0; i < BITS && complete; i++) {
                s[i] = seen[i][bit(digest, i)];
                complete = s[i] != null;
            }
            if (complete) {
                IO.println("Forgery after " + tries + " tries, verifies: "
                        + verify(pub, forged, s));
                break;
            }
        }
    }

    /** Reveals, for each bit of the digest, the secret of that bit value. */
    static byte[][] sign(byte[][][] secret, byte[] message) throws Exception {
        byte[] digest = sha256(message);
        byte[][] sig = new byte[BITS][];
        for (int i = 0; i < BITS; i++) {
            sig[i] = secret[i][bit(digest, i)];
        }
        return sig;
    }

    /** Hashes each revealed secret and compares it with the public key. */
    static boolean verify(byte[][][] pub, byte[] message, byte[][] sig)
            throws Exception {
        byte[] digest = sha256(message);
        boolean ok = true;
        for (int i = 0; i < BITS; i++) {
            ok &= MessageDigest.isEqual(sha256(sig[i]), pub[i][bit(digest, i)]);
        }
        return ok;
    }

    static int bit(byte[] digest, int i) {
        return (digest[i / 8] >> (7 - i % 8)) & 1;
    }

    static byte[] sha256(byte[] data) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
