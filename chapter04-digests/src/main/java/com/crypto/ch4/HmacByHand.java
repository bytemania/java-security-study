package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** HMAC-SHA-256 written out step by step (educational only), checked against the JDK. */
public class HmacByHand {
    private static final int BLOCK = 64;   // block size of SHA-256 in bytes

    static void main() throws Exception {
        // Test case 1 of RFC 4231
        byte[] key = new byte[20];
        Arrays.fill(key, (byte) 0x0b);
        byte[] data = "Hi There".getBytes(StandardCharsets.US_ASCII);

        byte[] mine = hmac(key, data);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] jdk = mac.doFinal(data);

        IO.println("by hand: " + HexFormat.of().formatHex(mine));
        IO.println("JDK    : " + HexFormat.of().formatHex(jdk));
        IO.println("equal  : " + Arrays.equals(mine, jdk));
    }

    static byte[] hmac(byte[] key, byte[] data) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        if (key.length > BLOCK) {
            key = sha.digest(key);               // a long key is hashed first
        }
        byte[] padded = Arrays.copyOf(key, BLOCK);   // then padded with zeros
        byte[] inner = new byte[BLOCK];
        byte[] outer = new byte[BLOCK];
        for (int i = 0; i < BLOCK; i++) {
            inner[i] = (byte) (padded[i] ^ 0x36);    // key XOR ipad
            outer[i] = (byte) (padded[i] ^ 0x5c);    // key XOR opad
        }
        sha.update(inner);
        sha.update(data);
        byte[] innerHash = sha.digest();             // H((K XOR ipad) || message)
        sha.update(outer);
        sha.update(innerHash);
        return sha.digest();                         // H((K XOR opad) || inner hash)
    }
}
