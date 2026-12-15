package com.crypto.ch6;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Shamir's threshold scheme over a prime field: n shares, any t of them recover the secret. */
public class Shamir {
    record Share(int x, BigInteger y) { }

    /** A prime larger than any 256-bit secret: 2^521 - 1. */
    static final BigInteger P = BigInteger.ONE.shiftLeft(521).subtract(BigInteger.ONE);
    static final SecureRandom RANDOM = new SecureRandom();

    /** f(x) = secret + a_1 x + ... + a_(t-1) x^(t-1) mod p, with random a_i; share i is (i, f(i)). */
    static List<Share> split(BigInteger secret, int n, int t, BigInteger p) {
        BigInteger[] a = new BigInteger[t];
        a[0] = secret;
        for (int i = 1; i < t; i++) {
            a[i] = new BigInteger(p.bitLength() + 64, RANDOM).mod(p);     // extra bits: no visible bias
        }
        List<Share> shares = new ArrayList<>();
        for (int x = 1; x <= n; x++) {
            BigInteger y = BigInteger.ZERO;
            for (int i = t - 1; i >= 0; i--) {                            // Horner's rule
                y = y.multiply(BigInteger.valueOf(x)).add(a[i]).mod(p);
            }
            shares.add(new Share(x, y));
        }
        return shares;
    }

    /** Lagrange interpolation: the value at x0 of the one polynomial that goes through all the points. */
    static BigInteger interpolate(List<Share> points, int x0, BigInteger p) {
        BigInteger sum = BigInteger.ZERO;
        for (Share si : points) {
            BigInteger num = BigInteger.ONE, den = BigInteger.ONE;
            for (Share sj : points) {
                if (sj.x() == si.x()) continue;
                num = num.multiply(BigInteger.valueOf(x0 - sj.x())).mod(p);
                den = den.multiply(BigInteger.valueOf(si.x() - sj.x())).mod(p);
            }
            sum = sum.add(si.y().multiply(num).multiply(den.modInverse(p))).mod(p);
        }
        return sum;
    }

    static BigInteger combine(List<Share> shares, BigInteger p) {
        return interpolate(shares, 0, p);                                 // the secret is f(0)
    }

    static void main() {
        // The small example of the text: p = 17, f(x) = 11 + 3x + 7x^2, shares 2, 4 and 5
        BigInteger p17 = BigInteger.valueOf(17);
        List<Share> small = List.of(new Share(2, BigInteger.valueOf(11)),
                new Share(4, BigInteger.valueOf(16)), new Share(5, BigInteger.valueOf(14)));
        IO.println("small example     : " + combine(small, p17));

        // A 256-bit key split 3-of-5
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        BigInteger secret = new BigInteger(1, key);
        List<Share> shares = split(secret, 5, 3, P);
        for (Share s : shares) {
            IO.println("share %d: %d bits, starts %s".formatted(s.x(), s.y().bitLength(),
                    HexFormat.of().formatHex(s.y().toByteArray(), 0, 6)));
        }
        IO.println("shares 1, 3, 5    : " + combine(List.of(shares.get(0), shares.get(2), shares.get(4)), P).equals(secret));
        IO.println("shares 2, 4, 5    : " + combine(List.of(shares.get(1), shares.get(3), shares.get(4)), P).equals(secret));
        IO.println("shares 1, 2 only  : " + combine(List.of(shares.get(0), shares.get(1)), P).equals(secret));

        // Two shares fit every possible secret: for any guess there is a third share that completes it
        BigInteger guess = new BigInteger(256, RANDOM);
        List<Share> two = List.of(shares.get(0), shares.get(1));
        List<Share> forged = new ArrayList<>(two);
        forged.add(new Share(0, guess));                                  // pretend the secret is the guess
        BigInteger thirdY = interpolate(forged, 3, P);                    // what share 3 would have to be
        BigInteger back = combine(List.of(two.get(0), two.get(1), new Share(3, thirdY)), P);
        IO.println("guess is possible : " + back.equals(guess));
    }
}
