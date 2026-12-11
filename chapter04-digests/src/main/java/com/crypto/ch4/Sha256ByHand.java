package com.crypto.ch4;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

/** SHA-256 written out step by step (educational only), checked against the JDK. */
public class Sha256ByHand {
    private static final int[] PRIMES = primes(64);
    private static final int[] START = new int[8];    // roots of 8 primes
    private static final int[] K = new int[64];       // roots of 64 primes

    static {
        for (int i = 0; i < 64; i++) {
            K[i] = (int) root(PRIMES[i], 3, 32);
        }
        for (int i = 0; i < 8; i++) {
            START[i] = (int) root(PRIMES[i], 2, 32);
        }
    }

    static void main() throws Exception {
        String[] texts = {"abc", "a".repeat(55), "a".repeat(56)};
        for (String text : texts) {
            byte[] message = text.getBytes(StandardCharsets.US_ASCII);
            byte[] padded = pad(message);
            byte[] mine = digest(message);
            byte[] jdk = MessageDigest.getInstance("SHA-256").digest(message);
            IO.println("%2d bytes -> %3d bytes padded, %d block(s), same as JDK: %b".formatted(
                    message.length, padded.length, padded.length / 64, Arrays.equals(mine, jdk)));
        }
        byte[] abc = pad("abc".getBytes(StandardCharsets.US_ASCII));
        IO.println("padded \"abc\": " + HexFormat.of().formatHex(abc, 0, 8)
                + " ... " + HexFormat.of().formatHex(abc, 56, 64));
        IO.println("first start value %08x, first constant %08x".formatted(START[0], K[0]));
    }

    /** The message, a one bit (0x80), zeros, and the length in bits as 8 bytes. */
    static byte[] pad(byte[] message) {
        int length = ((message.length + 8) / 64 + 1) * 64;
        byte[] padded = Arrays.copyOf(message, length);
        padded[message.length] = (byte) 0x80;
        ByteBuffer.wrap(padded).putLong(length - 8, message.length * 8L);
        return padded;
    }

    static byte[] digest(byte[] message) {
        int[] h = START.clone();
        byte[] padded = pad(message);
        for (int offset = 0; offset < padded.length; offset += 64) {
            compress(h, ByteBuffer.wrap(padded, offset, 64));
        }
        ByteBuffer out = ByteBuffer.allocate(32);
        for (int word : h) {
            out.putInt(word);
        }
        return out.array();
    }

    /** The compression function: 64 rounds that mix one block into the state h. */
    static void compress(int[] h, ByteBuffer block) {
        int[] w = new int[64];
        for (int t = 0; t < 16; t++) {
            w[t] = block.getInt();                       // the block, as 16 words
        }
        for (int t = 16; t < 64; t++) {                  // the message schedule: 48 more words
            int s0 = Integer.rotateRight(w[t - 15], 7) ^ Integer.rotateRight(w[t - 15], 18) ^ (w[t - 15] >>> 3);
            int s1 = Integer.rotateRight(w[t - 2], 17) ^ Integer.rotateRight(w[t - 2], 19) ^ (w[t - 2] >>> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        int a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int t = 0; t < 64; t++) {
            int s1 = Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25);
            int choose = (e & f) ^ (~e & g);             // e chooses between f and g
            int t1 = hh + s1 + choose + K[t] + w[t];
            int s0 = Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22);
            int majority = (a & b) ^ (a & c) ^ (b & c); // the majority of a, b and c
            int t2 = s0 + majority;
            hh = g; g = f; f = e; e = d + t1;            // the eight words shift along
            d = c; c = b; b = a; a = t1 + t2;
        }
        int[] sum = {a, b, c, d, e, f, g, hh};
        for (int i = 0; i < 8; i++) {
            h[i] += sum[i];                              // feed-forward: add the old state
        }
    }

    /** The first 32 bits of the fractional part of the n-th root of p. */
    static long root(int p, int n, int bits) {
        BigInteger scaled = BigInteger.valueOf(p).shiftLeft(n * bits);   // p * 2^(n*bits)
        BigInteger low = BigInteger.ZERO;
        BigInteger high = BigInteger.ONE.shiftLeft(bits + 4);
        while (low.add(BigInteger.ONE).compareTo(high) < 0) {            // integer n-th root
            BigInteger mid = low.add(high).shiftRight(1);
            if (mid.pow(n).compareTo(scaled) <= 0) { low = mid; } else { high = mid; }
        }
        return low.longValue() & 0xffffffffL;
    }

    static int[] primes(int count) {
        int[] result = new int[count];
        for (int n = 2, found = 0; found < count; n++) {
            boolean prime = true;
            for (int d = 2; d * d <= n; d++) {
                if (n % d == 0) { prime = false; break; }
            }
            if (prime) { result[found++] = n; }
        }
        return result;
    }
}
