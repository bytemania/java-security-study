package com.crypto.ch5;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** AES-GCM written out with AES, XOR and GHASH (educational only), checked against the JDK. */
public class GcmByHand {
    static void main() throws Exception {
        // Test case 2 of the GCM specification: zero key, zero nonce, one zero block
        byte[] zero16 = new byte[16];
        byte[][] tc2 = encrypt(new SecretKeySpec(zero16, "AES"), new byte[12], new byte[0], zero16);
        Demo.print("TC2 cipher", tc2[0]);
        Demo.print("TC2 tag", tc2[1]);

        // A message with AAD, compared with the JDK
        byte[] aad = "to: bob, msg-id: 42".getBytes(StandardCharsets.US_ASCII);
        byte[] text = "meet at noon, bring the documents".getBytes(StandardCharsets.US_ASCII);
        byte[][] mine = encrypt(Demo.KEY, Demo.NONCE, aad, text);
        Cipher jdk = Cipher.getInstance("AES/GCM/NoPadding");
        jdk.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        jdk.updateAAD(aad);
        byte[] expected = jdk.doFinal(text);
        byte[] both = ByteBuffer.allocate(expected.length).put(mine[0]).put(mine[1]).array();
        IO.println("same as the JDK: " + Arrays.equals(both, expected));
    }

    /** Returns {ciphertext, tag}. */
    static byte[][] encrypt(SecretKeySpec key, byte[] nonce, byte[] aad, byte[] text) throws Exception {
        Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, key);
        byte[] h = aes.doFinal(new byte[16]);                 // hash key H = E_K(0^128)
        byte[] j0 = Arrays.copyOf(nonce, 16);                  // J0 = nonce || 00000001
        j0[15] = 1;

        byte[] out = new byte[text.length];                    // CTR, starting at J0 + 1
        byte[] counter = j0.clone();
        for (int i = 0; i < text.length; i += 16) {
            increment(counter);
            byte[] pad = aes.doFinal(counter);
            for (int j = i; j < Math.min(i + 16, text.length); j++) {
                out[j] = (byte) (text[j] ^ pad[j - i]);
            }
        }

        byte[] s = ghash(h, aad, out);                         // authenticate AAD and ciphertext
        byte[] tag = aes.doFinal(j0);                          // tag = E_K(J0) XOR S
        for (int i = 0; i < 16; i++) {
            tag[i] ^= s[i];
        }
        return new byte[][] {out, tag};
    }

    /** GHASH over AAD and ciphertext, each padded with zeros, then their lengths in bits. */
    static byte[] ghash(byte[] h, byte[] aad, byte[] ciphertext) {
        byte[] y = new byte[16];
        y = absorb(y, h, aad);
        y = absorb(y, h, ciphertext);
        byte[] lengths = ByteBuffer.allocate(16).putLong(aad.length * 8L).putLong(ciphertext.length * 8L).array();
        return absorb(y, h, lengths);
    }

    static byte[] absorb(byte[] y, byte[] h, byte[] data) {
        for (int i = 0; i < data.length; i += 16) {
            for (int j = i; j < Math.min(i + 16, data.length); j++) {
                y[j - i] ^= data[j];                           // Y = (Y XOR block) * H
            }
            y = multiply(y, h);
        }
        return y;
    }

    /** Multiplication in GF(2^128) with the bit order of GCM (Algorithm 1 of SP 800-38D). */
    static byte[] multiply(byte[] x, byte[] y) {
        byte[] z = new byte[16];
        byte[] v = y.clone();
        for (int i = 0; i < 128; i++) {
            if ((x[i / 8] >> (7 - i % 8) & 1) == 1) {          // bit i of x, from the left
                for (int j = 0; j < 16; j++) {
                    z[j] ^= v[j];
                }
            }
            boolean lsb = (v[15] & 1) == 1;                    // v = v * x: shift right ...
            for (int j = 15; j > 0; j--) {
                v[j] = (byte) ((v[j] & 0xff) >>> 1 | (v[j - 1] & 1) << 7);
            }
            v[0] = (byte) ((v[0] & 0xff) >>> 1);
            if (lsb) {
                v[0] ^= (byte) 0xe1;                           // ... and reduce with R = e1 || 0^120
            }
        }
        return z;
    }

    static void increment(byte[] counter) {                    // the last 32 bits count
        for (int i = 15; i >= 12; i--) {
            if (++counter[i] != 0) {
                break;
            }
        }
    }
}
