package com.crypto.ch5;

import java.nio.ByteBuffer;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** AES Key Wrap (RFC 3394) written out (educational only), checked against the RFC and the JDK. */
public class KeyWrapByHand {
    static final long IV = 0xa6a6a6a6a6a6a6a6L;               // the default initial value

    static void main() throws Exception {
        // Test vector 4.1 of RFC 3394: a 128-bit key wrapped with a 128-bit KEK
        SecretKeySpec kek = new SecretKeySpec(Demo.HEX.parseHex("000102030405060708090a0b0c0d0e0f"), "AES");
        byte[] keyData = Demo.HEX.parseHex("00112233445566778899aabbccddeeff");

        byte[] wrapped = wrap(kek, keyData);
        Demo.print("wrapped", wrapped);

        Cipher jdk = Cipher.getInstance("AESWrap");
        jdk.init(Cipher.WRAP_MODE, kek);
        IO.println("same as the JDK: " + Arrays.equals(wrapped, jdk.wrap(new SecretKeySpec(keyData, "AES"))));

        Demo.print("unwrapped", unwrap(kek, wrapped));
        wrapped[20] ^= 1;                                       // damage one bit
        try {
            unwrap(kek, wrapped);
        } catch (SecurityException e) {
            IO.println("damaged: " + e.getMessage());
        }
    }

    static byte[] wrap(SecretKey kek, byte[] keyData) throws Exception {
        Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, kek);
        int n = keyData.length / 8;                             // number of 64-bit blocks
        long a = IV;
        long[] r = new long[n + 1];                             // r[1..n]
        ByteBuffer in = ByteBuffer.wrap(keyData);
        for (int i = 1; i <= n; i++) {
            r[i] = in.getLong();
        }
        for (int j = 0; j < 6; j++) {                           // six passes over all blocks
            for (int i = 1; i <= n; i++) {
                byte[] in16 = ByteBuffer.allocate(16).putLong(a).putLong(r[i]).array();
                byte[] b = aes.doFinal(in16);                   // B = AES(KEK, A | R[i])
                ByteBuffer bb = ByteBuffer.wrap(b);
                a = bb.getLong() ^ (n * j + i);                 // A = MSB64(B) XOR t
                r[i] = bb.getLong();                            // R[i] = LSB64(B)
            }
        }
        ByteBuffer out = ByteBuffer.allocate(8 * (n + 1)).putLong(a);
        for (int i = 1; i <= n; i++) {
            out.putLong(r[i]);
        }
        return out.array();
    }

    static byte[] unwrap(SecretKey kek, byte[] wrapped) throws Exception {
        Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
        aes.init(Cipher.DECRYPT_MODE, kek);
        int n = wrapped.length / 8 - 1;
        ByteBuffer in = ByteBuffer.wrap(wrapped);
        long a = in.getLong();
        long[] r = new long[n + 1];
        for (int i = 1; i <= n; i++) {
            r[i] = in.getLong();
        }
        for (int j = 5; j >= 0; j--) {                          // the same steps backwards
            for (int i = n; i >= 1; i--) {
                long t = n * j + i;
                byte[] b = aes.doFinal(ByteBuffer.allocate(16).putLong(a ^ t).putLong(r[i]).array());
                ByteBuffer bb = ByteBuffer.wrap(b);
                a = bb.getLong();
                r[i] = bb.getLong();
            }
        }
        if (a != IV) {                                          // the integrity check
            throw new SecurityException("integrity check failed, A = " + Long.toHexString(a));
        }
        ByteBuffer out = ByteBuffer.allocate(8 * n);
        for (int i = 1; i <= n; i++) {
            out.putLong(r[i]);
        }
        return out.array();
    }
}
