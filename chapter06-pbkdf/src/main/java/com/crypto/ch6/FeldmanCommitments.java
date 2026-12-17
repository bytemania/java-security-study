package com.crypto.ch6;

import java.math.BigInteger;
import java.security.SecureRandom;

/** Feldman's verifiable sharing: shares hide the secret, commitments do not. */
class FeldmanCommitments {
    static final SecureRandom RANDOM = new SecureRandom();

    static void main() {
        // A toy group of about 20 bits: p = 2q + 1 with q prime, g = 4 has order q
        BigInteger q = BigInteger.ONE.shiftLeft(20);
        while (!q.isProbablePrime(64) || !safe(q).isProbablePrime(64)) {
            q = q.add(BigInteger.ONE);
        }
        BigInteger p = safe(q);
        BigInteger g = BigInteger.valueOf(4);

        // Shamir 3-of-5 over the integers mod q: f(x) = a0 + a1 x + a2 x^2, secret a0
        int t = 3;
        int n = 5;
        BigInteger[] a = new BigInteger[t];
        BigInteger[] commitment = new BigInteger[t];
        for (int j = 0; j < t; j++) {
            a[j] = new BigInteger(q.bitLength() + 64, RANDOM).mod(q);
            commitment[j] = g.modPow(a[j], p);     // Feldman: publish C_j = g^(a_j)
        }

        // Each holder checks g^(f(i)) against the product of C_j^(i^j)
        int valid = 0;
        for (int i = 1; i <= n; i++) {
            BigInteger share = f(a, i, q);
            BigInteger expected = BigInteger.ONE;
            for (int j = 0; j < t; j++) {
                BigInteger power = BigInteger.valueOf(i).pow(j);
                expected = expected.multiply(commitment[j].modPow(power, p)).mod(p);
            }
            valid += g.modPow(share, p).equals(expected) ? 1 : 0;
        }
        IO.println("group order q: " + q.bitLength() + " bits");
        IO.println("shares that verify: " + valid + " of " + n);

        // Shor's algorithm finds the discrete log of C_0; a search stands in here
        BigInteger x = BigInteger.ZERO;
        BigInteger y = BigInteger.ONE;
        while (!y.equals(commitment[0])) {
            x = x.add(BigInteger.ONE);
            y = y.multiply(g).mod(p);
        }
        IO.println("secret from C_0 alone, no shares: " + x.equals(a[0]));
    }

    static BigInteger f(BigInteger[] a, int x, BigInteger q) {
        BigInteger result = BigInteger.ZERO;
        for (int j = a.length - 1; j >= 0; j--) {          // Horner's rule
            result = result.multiply(BigInteger.valueOf(x)).add(a[j]).mod(q);
        }
        return result;
    }

    static BigInteger safe(BigInteger q) {
        return q.shiftLeft(1).add(BigInteger.ONE);
    }
}
