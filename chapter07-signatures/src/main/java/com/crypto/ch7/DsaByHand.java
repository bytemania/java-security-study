package com.crypto.ch7;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.DSAParams;
import java.security.interfaces.DSAPrivateKey;
import java.security.interfaces.DSAPublicKey;
import java.util.Arrays;

/** DSA with BigInteger: verify a JDK signature, then show why k must never repeat. */
public class DsaByHand {
    static BigInteger p, q, g;

    /** The leftmost bits of the digest, as many as q has. */
    static BigInteger h(byte[] message) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(message);
        BigInteger e = new BigInteger(1, digest);
        int extra = 256 - q.bitLength();
        return extra > 0 ? e.shiftRight(extra) : e;
    }

    static boolean verify(BigInteger y, byte[] m, BigInteger r, BigInteger s)
            throws Exception {
        if (r.signum() <= 0 || r.compareTo(q) >= 0
                || s.signum() <= 0 || s.compareTo(q) >= 0) {
            return false;
        }
        BigInteger w = s.modInverse(q);
        BigInteger u1 = h(m).multiply(w).mod(q);
        BigInteger u2 = r.multiply(w).mod(q);
        BigInteger v = g.modPow(u1, p).multiply(y.modPow(u2, p)).mod(p).mod(q);
        return v.equals(r);
    }

    /** Signs with a given k: { r, s }. Never choose k like this in real code. */
    static BigInteger[] sign(BigInteger x, byte[] m, BigInteger k) throws Exception {
        BigInteger r = g.modPow(k, p).mod(q);
        BigInteger s = k.modInverse(q).multiply(h(m).add(x.multiply(r))).mod(q);
        return new BigInteger[] {r, s};
    }

    static void main() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        DSAParams params = ((DSAPublicKey) pair.getPublic()).getParams();
        p = params.getP(); q = params.getQ(); g = params.getG();
        BigInteger y = ((DSAPublicKey) pair.getPublic()).getY();
        BigInteger x = ((DSAPrivateKey) pair.getPrivate()).getX();
        IO.println("p, q bits      : %d, %d".formatted(p.bitLength(), q.bitLength()));

        // 1. the JDK signs, our code verifies (P1363 format: r and s side by side)
        byte[] m1 = "first message".getBytes(StandardCharsets.UTF_8);
        Signature jdk = Signature.getInstance("SHA256withDSAinP1363Format");
        jdk.initSign(pair.getPrivate());
        jdk.update(m1);
        byte[] sig = jdk.sign();
        int n = sig.length / 2;
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(sig, 0, n));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, n, 2 * n));
        IO.println("JDK sig valid  : " + verify(y, m1, r, s));
        IO.println("other message  : " + verify(y, "x".getBytes(), r, s));

        // 2. two messages signed with the same k
        BigInteger k = new BigInteger(q.bitLength() - 1, new SecureRandom());
        byte[] m2 = "second message".getBytes(StandardCharsets.UTF_8);
        BigInteger[] s1 = sign(x, m1, k);
        BigInteger[] s2 = sign(x, m2, k);
        IO.println("same r         : " + s1[0].equals(s2[0]));

        // k = (h1 - h2) / (s1 - s2), then x = (s1 k - h1) / r, all mod q
        BigInteger kFound = h(m1).subtract(h(m2))
            .multiply(s1[1].subtract(s2[1]).modInverse(q)).mod(q);
        BigInteger xFound = s1[1].multiply(kFound).subtract(h(m1))
            .multiply(s1[0].modInverse(q)).mod(q);
        IO.println("k recovered    : " + kFound.equals(k));
        IO.println("x recovered    : " + xFound.equals(x));
    }
}
