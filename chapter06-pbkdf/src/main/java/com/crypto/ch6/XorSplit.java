package com.crypto.ch6;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

/** The simplest split: n shares, and all n are needed. */
public class XorSplit {
    static final SecureRandom RANDOM = new SecureRandom();

    /** n - 1 random shares, and a last one that makes the XOR of all of them equal to the secret. */
    static byte[][] split(byte[] secret, int n) {
        byte[][] shares = new byte[n][];
        byte[] last = secret.clone();
        for (int i = 0; i < n - 1; i++) {
            shares[i] = new byte[secret.length];
            RANDOM.nextBytes(shares[i]);
            for (int k = 0; k < last.length; k++) last[k] ^= shares[i][k];
        }
        shares[n - 1] = last;
        return shares;
    }

    static byte[] combine(byte[][] shares) {
        byte[] out = new byte[shares[0].length];
        for (byte[] s : shares) for (int k = 0; k < out.length; k++) out[k] ^= s[k];
        return out;
    }

    static void main() {
        byte[] key = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f");
        byte[][] shares = split(key, 3);
        IO.println("all 3 shares : " + Arrays.equals(combine(shares), key));
        IO.println("2 of 3 shares: " + Arrays.equals(combine(Arrays.copyOf(shares, 2)), key));
    }
}
