package com.crypto.ch4;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/** Counts how many of the 256 bits of the working words differ after each round,
 *  for two messages that differ in one bit ("abc" and "abb"). */
public class Sha256Diffusion {
    static void main() {
        int[][] x = rounds("abc");
        int[][] y = rounds("abb");
        IO.println("round  differing bits of 256");
        for (int t = 0; t < 64; t++) {
            if (t < 12 || t == 15 || t == 23 || t == 31 || t == 63) {
                int diff = 0;
                for (int i = 0; i < 8; i++) {
                    diff += Integer.bitCount(x[t][i] ^ y[t][i]);
                }
                IO.println("%5d  %3d".formatted(t + 1, diff));
            }
        }
    }

    /** The eight working words after each of the 64 rounds. */
    static int[][] rounds(String text) {
        int[] primes = Sha256ByHand.primes(64);
        int[] k = new int[64];
        for (int i = 0; i < 64; i++) {
            k[i] = (int) Sha256ByHand.root(primes[i], 3, 32);
        }
        int[] v = new int[8];
        for (int i = 0; i < 8; i++) {
            v[i] = (int) Sha256ByHand.root(primes[i], 2, 32);
        }
        ByteBuffer block = ByteBuffer.wrap(Sha256ByHand.pad(text.getBytes(StandardCharsets.US_ASCII)));
        int[] w = new int[64];
        for (int t = 0; t < 16; t++) {
            w[t] = block.getInt();
        }
        for (int t = 16; t < 64; t++) {
            int s0 = Integer.rotateRight(w[t - 15], 7) ^ Integer.rotateRight(w[t - 15], 18) ^ (w[t - 15] >>> 3);
            int s1 = Integer.rotateRight(w[t - 2], 17) ^ Integer.rotateRight(w[t - 2], 19) ^ (w[t - 2] >>> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        int[][] result = new int[64][];
        int a = v[0], b = v[1], c = v[2], d = v[3], e = v[4], f = v[5], g = v[6], h = v[7];
        for (int t = 0; t < 64; t++) {
            int s1 = Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25);
            int t1 = h + s1 + ((e & f) ^ (~e & g)) + k[t] + w[t];
            int s0 = Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22);
            int t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
            result[t] = new int[] {a, b, c, d, e, f, g, h};
        }
        return result;
    }
}
