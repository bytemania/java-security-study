package com.crypto.ch1;

import java.math.BigInteger;

/** Simulates the quantum step of Shor's algorithm with ordinary arithmetic. */
public class ShorSimulation {
    static void main() {
        factor(15, 7);
        factor(21, 2);
    }

    static void factor(int n, int a) {
        int t = 2 * (32 - Integer.numberOfLeadingZeros(n));      // 2^t >= n^2
        int q = 1 << t;
        int[] f = new int[q];                                   // f(x) = a^x mod n
        for (int x = 0; x < q; x++) {
            f[x] = BigInteger.valueOf(a).modPow(BigInteger.valueOf(x),
                BigInteger.valueOf(n)).intValue();
        }
        IO.println("N = %d, a = %d, %d counting qubits (Q = %d)".formatted(
            n, a, t, q));
        for (int y = 0; y < q; y++) {
            double p = probability(f, n, q, y);                 // after the QFT
            if (p < 0.05) continue;
            int r = denominator(y, q, n);
            IO.println("  y = %4d  p = %.3f  y/Q ~ %d/%d  %s".formatted(y, p,
                y == 0 ? 0 : (int) Math.round((double) y * r / q), r,
                check(n, a, r)));
        }
    }

    /** Probability of reading y: |amplitude|^2, summed over the values of f. */
    static double probability(int[] f, int n, int q, int y) {
        double[] re = new double[n], im = new double[n];
        for (int x = 0; x < q; x++) {
            double angle = 2 * Math.PI * ((long) x * y % q) / q;
            re[f[x]] += Math.cos(angle);
            im[f[x]] += Math.sin(angle);
        }
        double p = 0;
        for (int v = 0; v < n; v++) p += re[v] * re[v] + im[v] * im[v];
        return p / ((double) q * q);
    }

    /** Continued fractions: the last convergent of y/q with a denominator < n. */
    static int denominator(int y, int q, int n) {
        long num = y, den = q, h0 = 0, h1 = 1, k0 = 1, k1 = 0;
        while (den != 0) {
            long c = num / den, rest = num % den;
            long h2 = c * h1 + h0, k2 = c * k1 + k0;
            if (k2 >= n) break;
            h0 = h1; h1 = h2; k0 = k1; k1 = k2;
            num = den;
            den = rest;
        }
        return (int) k1;
    }

    static String check(int n, int a, int r) {
        BigInteger bn = BigInteger.valueOf(n), ba = BigInteger.valueOf(a);
        if (ba.modPow(BigInteger.valueOf(r), bn).intValue() != 1) {
            return "r = " + r + ": a^r mod N is not 1, try again";
        }
        if (r % 2 == 1) return "r = " + r + " is odd, try again";
        BigInteger half = ba.modPow(BigInteger.valueOf(r / 2), bn);
        if (half.intValue() == n - 1) return "a^(r/2) = -1 mod N, try again";
        BigInteger p = half.subtract(BigInteger.ONE).gcd(bn);
        BigInteger p2 = half.add(BigInteger.ONE).gcd(bn);
        return "r = " + r + ", factors " + p.min(p2) + " x " + p.max(p2);
    }
}
