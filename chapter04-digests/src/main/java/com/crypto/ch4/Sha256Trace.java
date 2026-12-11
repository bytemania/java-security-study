package com.crypto.ch4;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/** Follows the rounds of SHA-256 for the message "abc" and prints the words. */
public class Sha256Trace {
    static void main() {
        int[] primes = Sha256ByHand.primes(64);
        int[] k = new int[64];
        for (int i = 0; i < 64; i++) {
            k[i] = (int) Sha256ByHand.root(primes[i], 3, 32);
        }
        int[] h = new int[8];
        for (int i = 0; i < 8; i++) {
            h[i] = (int) Sha256ByHand.root(primes[i], 2, 32);
        }
        ByteBuffer block = ByteBuffer.wrap(Sha256ByHand.pad("abc".getBytes(StandardCharsets.US_ASCII)));

        int[] w = new int[64];
        for (int t = 0; t < 16; t++) {
            w[t] = block.getInt();
        }
        for (int t = 16; t < 64; t++) {
            int s0 = Integer.rotateRight(w[t - 15], 7) ^ Integer.rotateRight(w[t - 15], 18) ^ (w[t - 15] >>> 3);
            int s1 = Integer.rotateRight(w[t - 2], 17) ^ Integer.rotateRight(w[t - 2], 19) ^ (w[t - 2] >>> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        IO.println("W[0]  = %08x   W[1]  = %08x   W[15] = %08x".formatted(w[0], w[1], w[15]));
        IO.println("W[16] = %08x   W[17] = %08x   W[63] = %08x".formatted(w[16], w[17], w[63]));
        IO.println();

        int a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        IO.println("start: a=%08x e=%08x".formatted(a, e));
        for (int t = 0; t < 64; t++) {
            int s1 = Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25);
            int choose = (e & f) ^ (~e & g);
            int t1 = hh + s1 + choose + k[t] + w[t];
            int s0 = Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22);
            int majority = (a & b) ^ (a & c) ^ (b & c);
            int t2 = s0 + majority;
            if (t == 0) {
                IO.println("round 0: h=%08x  S1(e)=%08x  Ch=%08x  K+W=%08x".formatted(hh, s1, choose, k[t] + w[t]));
                IO.println("         S0(a)=%08x  Maj=%08x  d=%08x\n".formatted(s0, majority, d));
                IO.println("round      K[t]      W[t]        T1        T2         a         e");
            }
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
            if (t < 4 || t == 63) {
                IO.println("%5d  %08x  %08x  %08x  %08x  %08x  %08x".formatted(t, k[t], w[t], t1, t2, a, e));
            }
        }
        int[] sum = {a, b, c, d, e, f, g, hh};
        IO.print("state after the block:");
        for (int i = 0; i < 8; i++) {
            IO.print(" %08x".formatted(h[i] + sum[i]));
        }
        IO.println();
    }
}
