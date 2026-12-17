package com.crypto.ch6;

import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.DHParameterSpec;

/** Feldman's verifiable secret sharing, 3-of-5, in the JDK's 2048-bit DH group. */
class FeldmanVss {
    static final SecureRandom RANDOM = new SecureRandom();
    static BigInteger p, q, g;

    static void main() throws Exception {
        // The group: p = 2q + 1 with q prime, and g = 2 of order q (RFC 3526)
        KeyPairGenerator dh = KeyPairGenerator.getInstance("DH");
        dh.initialize(2048);
        DHParameterSpec group = ((DHPublicKey) dh.generateKeyPair().getPublic())
                .getParams();
        p = group.getP();
        g = group.getG();
        q = p.subtract(BigInteger.ONE).shiftRight(1);
        IO.println("p %d bits, q prime: %b, g^q = 1: %b".formatted(p.bitLength(),
                q.isProbablePrime(64), g.modPow(q, p).equals(BigInteger.ONE)));

        // Deal: a 256-bit key as f(0), shares f(1)..f(5) mod q, commitments g^(a_j)
        int t = 3, n = 5;
        BigInteger secret = new BigInteger(256, RANDOM);
        BigInteger[] a = coefficients(secret, t);
        BigInteger[] c = commit(a);
        BigInteger[] share = new BigInteger[n + 1];
        int valid = 0;
        for (int i = 1; i <= n; i++) {
            share[i] = f(a, i);
            valid += verify(i, share[i], c) ? 1 : 0;
        }
        IO.println("shares %d bytes, commitments %d x %d bytes".formatted(
                bytes(q), t, bytes(p)));
        IO.println("shares that verify: " + valid + " of " + n);

        // A cheating dealer, or a damaged share, is caught by the holder
        BigInteger wrong = share[4].add(BigInteger.ONE).mod(q);
        IO.println("share 4 plus one verifies: " + verify(4, wrong, c));

        // Recovery: check each share first, then interpolate at x = 0
        int[] holders = {1, 2, 3};
        BigInteger recovered = interpolate(holders, share);
        IO.println("recovered from 1, 2, 3: " + recovered.equals(secret)
                + ", and g^S = C_0: " + g.modPow(recovered, p).equals(c[0]));

        // C_0 = g^S lets anyone test a guess: a low-entropy secret falls at once
        BigInteger pin = BigInteger.valueOf(RANDOM.nextInt(10_000));
        BigInteger c0 = commit(coefficients(pin, t))[0];
        int guesses = 0;
        BigInteger y = BigInteger.ONE;                      // g^guess
        while (!y.equals(c0)) {
            y = y.multiply(g).mod(p);
            guesses++;
        }
        IO.println("4-digit PIN from C_0 alone: %b, after %d guesses".formatted(
                pin.equals(BigInteger.valueOf(guesses)), guesses + 1));
    }

    static BigInteger[] coefficients(BigInteger secret, int t) {
        BigInteger[] a = new BigInteger[t];
        a[0] = secret;
        for (int j = 1; j < t; j++) {
            a[j] = new BigInteger(q.bitLength() + 64, RANDOM).mod(q);
        }
        return a;
    }

    /** Feldman's commitments: C_j = g^(a_j) mod p, published to every holder. */
    static BigInteger[] commit(BigInteger[] a) {
        BigInteger[] c = new BigInteger[a.length];
        for (int j = 0; j < a.length; j++) c[j] = g.modPow(a[j], p);
        return c;
    }

    /** Holder i checks g^(s_i) = C_0 * C_1^i * C_2^(i^2) * ... mod p. */
    static boolean verify(int i, BigInteger s, BigInteger[] c) {
        BigInteger expected = BigInteger.ONE;
        BigInteger power = BigInteger.ONE;                  // i^j mod q
        for (BigInteger cj : c) {
            expected = expected.multiply(cj.modPow(power, p)).mod(p);
            power = power.multiply(BigInteger.valueOf(i)).mod(q);
        }
        return g.modPow(s, p).equals(expected);
    }

    static BigInteger f(BigInteger[] a, int x) {           // Horner's rule, mod q
        BigInteger result = BigInteger.ZERO;
        for (int j = a.length - 1; j >= 0; j--) {
            result = result.multiply(BigInteger.valueOf(x)).add(a[j]).mod(q);
        }
        return result;
    }

    /** Lagrange interpolation at 0: S = sum of s_i prod x_j / (x_j - x_i), mod q. */
    static BigInteger interpolate(int[] x, BigInteger[] share) {
        BigInteger sum = BigInteger.ZERO;
        for (int i : x) {
            BigInteger num = BigInteger.ONE, den = BigInteger.ONE;
            for (int j : x) {
                if (j == i) continue;
                num = num.multiply(BigInteger.valueOf(j));
                den = den.multiply(BigInteger.valueOf(j - i));
            }
            sum = sum.add(share[i].multiply(num).multiply(den.modInverse(q)));
        }
        return sum.mod(q);
    }

    static int bytes(BigInteger m) {
        return (m.bitLength() + 7) / 8;
    }
}
