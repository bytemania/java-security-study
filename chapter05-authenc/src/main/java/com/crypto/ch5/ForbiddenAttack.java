package com.crypto.ch5;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/** The forbidden attack on a repeated GCM nonce, in its simplest form: two one-block messages. */
public class ForbiddenAttack {
    static void main() throws Exception {
        byte[] p1 = "pay 100 EUR to A".getBytes(StandardCharsets.US_ASCII);
        byte[] p2 = "pay 250 EUR to B".getBytes(StandardCharsets.US_ASCII);
        byte[] s1 = seal(p1);                                  // the same key and nonce, twice
        byte[] s2 = seal(p2);
        byte[] c1 = Arrays.copyOf(s1, 16), t1 = Arrays.copyOfRange(s1, 16, 32);
        byte[] c2 = Arrays.copyOf(s2, 16), t2 = Arrays.copyOfRange(s2, 16, 32);

        // T1 xor T2 = (C1 xor C2) * H^2, because the mask and the length block cancel
        byte[] h2 = GcmByHand.multiply(xor(t1, t2), inverse(xor(c1, c2)));
        byte[] h = h2;
        for (int i = 0; i < 127; i++) {
            h = GcmByHand.multiply(h, h);                      // square root: square 127 times
        }
        Demo.print("recovered H", h);

        Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, Demo.KEY);
        Demo.print("real H", aes.doFinal(new byte[16]));      // only to compare: the attacker lacks the key

        // Forge: turn the '1' of message 1 into '9'. The tag changes by delta * H^2.
        byte[] delta = new byte[16];
        delta[4] = '1' ^ '9';
        byte[] forged = new byte[32];
        System.arraycopy(xor(c1, delta), 0, forged, 0, 16);
        System.arraycopy(xor(t1, GcmByHand.multiply(delta, h2)), 0, forged, 16, 16);

        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.DECRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        IO.println("forged message accepted: "
                + new String(gcm.doFinal(forged), StandardCharsets.US_ASCII));
    }

    /** Inverse in GF(2^128): x^(2^128 - 2) is the product of x^(2^i) for i = 1 .. 127. */
    static byte[] inverse(byte[] x) {
        byte[] result = new byte[16];
        result[0] = (byte) 0x80;                                // the element 1 in GCM bit order
        byte[] power = x;
        for (int i = 1; i < 128; i++) {
            power = GcmByHand.multiply(power, power);
            result = GcmByHand.multiply(result, power);
        }
        return result;
    }

    static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[16];
        for (int i = 0; i < 16; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }

    static byte[] seal(byte[] text) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        return c.doFinal(text);
    }
}
