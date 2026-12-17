package com.crypto.ch7;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import javax.crypto.KeyAgreement;
import javax.crypto.interfaces.DHPrivateKey;
import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.DHParameterSpec;

/** Finite-field Diffie-Hellman with the JDK, checked by hand with BigInteger. */
public class DhByHand {
    static void main() throws Exception {
        // Alice generates a key pair in the default 2048-bit group
        KeyPairGenerator aliceGen = KeyPairGenerator.getInstance("DH");
        aliceGen.initialize(2048);
        KeyPair alice = aliceGen.generateKeyPair();
        DHParameterSpec group = ((DHPublicKey) alice.getPublic()).getParams();

        // Bob must use the same group: p and g
        KeyPairGenerator bobGen = KeyPairGenerator.getInstance("DH");
        bobGen.initialize(group);
        KeyPair bob = bobGen.generateKeyPair();

        // each side combines its private key with the other's public key
        KeyAgreement aliceKa = KeyAgreement.getInstance("DH");
        aliceKa.init(alice.getPrivate());
        aliceKa.doPhase(bob.getPublic(), true);
        byte[] aliceSecret = aliceKa.generateSecret();

        KeyAgreement bobKa = KeyAgreement.getInstance("DH");
        bobKa.init(bob.getPrivate());
        bobKa.doPhase(alice.getPublic(), true);
        byte[] bobSecret = bobKa.generateSecret();

        // by hand: Z = (g^b)^a mod p
        BigInteger p = group.getP();
        BigInteger a = ((DHPrivateKey) alice.getPrivate()).getX();
        BigInteger bobY = ((DHPublicKey) bob.getPublic()).getY();
        BigInteger z = bobY.modPow(a, p);
        byte[] byHand = toFixed(z, (p.bitLength() + 7) / 8);

        IO.println("p bits            : " + p.bitLength());
        IO.println("g                 : " + group.getG());
        IO.println("private bits      : " + a.bitLength());
        IO.println("secret bytes      : " + aliceSecret.length);
        IO.println("Alice == Bob      : "
                + Arrays.equals(aliceSecret, bobSecret));
        IO.println("by hand == JDK    : "
                + Arrays.equals(byHand, aliceSecret));
        IO.println("p is RFC 3526 #14 : " + p.equals(rfc3526Prime()));
        IO.println("(p - 1)/2 prime   : "
                + p.subtract(BigInteger.ONE).shiftRight(1).isProbablePrime(64));
    }

    /** RFC 3526: p = 2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 * pi) + 124476). */
    static BigInteger rfc3526Prime() {
        BigInteger piBits = pi(1918);
        return BigInteger.ONE.shiftLeft(2048)
                .subtract(BigInteger.ONE.shiftLeft(1984))
                .subtract(BigInteger.ONE)
                .add(piBits.add(BigInteger.valueOf(124476)).shiftLeft(64));
    }

    /** floor(2^bits * pi), by Machin: pi = 16 atan(1/5) - 4 atan(1/239). */
    static BigInteger pi(int bits) {
        int guard = 64;
        BigInteger one = BigInteger.ONE.shiftLeft(bits + guard);
        BigInteger pi = atanInverse(5, one).shiftLeft(4)
                .subtract(atanInverse(239, one).shiftLeft(2));
        return pi.shiftRight(guard);
    }

    /** atan(1/x) * one, from the series 1/x - 1/(3x^3) + 1/(5x^5) - ... */
    static BigInteger atanInverse(int x, BigInteger one) {
        BigInteger xx = BigInteger.valueOf((long) x * x);
        BigInteger power = one.divide(BigInteger.valueOf(x));
        BigInteger sum = power;
        for (int n = 3; power.signum() > 0; n += 2) {
            power = power.divide(xx);
            BigInteger term = power.divide(BigInteger.valueOf(n));
            sum = (n % 4 == 3) ? sum.subtract(term) : sum.add(term);
        }
        return sum;
    }

    /** Unsigned big-endian bytes of v, padded to the size of p. */
    static byte[] toFixed(BigInteger v, int size) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[size];
        int n = Math.min(raw.length, size);
        System.arraycopy(raw, raw.length - n, out, size - n, n);
        return out;
    }
}
