package com.crypto.ch4;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

/** Change one bit of the input and count how many bits of the digest change. */
public class Avalanche {
    static void main() throws Exception {
        byte[] original = "Hello World!".getBytes(StandardCharsets.UTF_8);
        byte[] changed = original.clone();
        changed[0] ^= 0x01;   // 'H' (0x48) becomes 'I' (0x49): one bit

        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] a = sha.digest(original);
        byte[] b = sha.digest(changed);

        IO.println("input 1: " + new String(original, StandardCharsets.UTF_8));
        IO.println("input 2: " + new String(changed, StandardCharsets.UTF_8));
        IO.println("digest 1: " + HexFormat.of().formatHex(a));
        IO.println("digest 2: " + HexFormat.of().formatHex(b));
        int different = new BigInteger(1, a).xor(new BigInteger(1, b)).bitCount();
        IO.println("bits that differ: " + different + " of " + a.length * 8);
    }
}
