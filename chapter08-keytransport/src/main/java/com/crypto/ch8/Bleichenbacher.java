package com.crypto.ch8;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

/** Bleichenbacher's 1998 attack, with the JDK's PKCS#1 v1.5 decryption as oracle. */
class Bleichenbacher {
    static Cipher server;                       // holds the private key
    static BigInteger n, e;
    static int k;                               // modulus length in bytes
    static long queries;

    /** The oracle: does the block decrypt to valid PKCS#1 v1.5 padding? */
    static boolean oracle(BigInteger c) throws Exception {
        queries++;
        try {
            server.doFinal(toBytes(c));
            return true;
        } catch (BadPaddingException ex) {
            return false;                       // the error a server must not reveal
        }
    }

    static boolean tryS(BigInteger c0, BigInteger s) throws Exception {
        return oracle(c0.multiply(s.modPow(e, n)).mod(n));
    }

    static BigInteger ceil(BigInteger a, BigInteger b) {
        BigInteger[] qr = a.divideAndRemainder(b);
        return qr[1].signum() > 0 ? qr[0].add(BigInteger.ONE) : qr[0];
    }

    static byte[] toBytes(BigInteger x) {
        byte[] raw = x.toByteArray(), out = new byte[k];
        int len = Math.min(raw.length, k);
        System.arraycopy(raw, raw.length - len, out, k - len, len);
        return out;
    }

    static BigInteger attack(BigInteger c0) throws Exception {
        BigInteger one = BigInteger.ONE, two = BigInteger.TWO;
        BigInteger b = one.shiftLeft(8 * (k - 2));
        BigInteger b2 = b.multiply(two), b3 = b.multiply(BigInteger.valueOf(3));
        List<BigInteger[]> m = new ArrayList<>();
        m.add(new BigInteger[] {b2, b3.subtract(one)});
        BigInteger s = ceil(n, b3);                      // step 2a
        while (!tryS(c0, s)) s = s.add(one);
        int round = 1;
        while (true) {
            List<BigInteger[]> next = new ArrayList<>();     // step 3: narrow
            for (BigInteger[] ab : m) {
                BigInteger rLo = ceil(ab[0].multiply(s).subtract(b3).add(one), n);
                BigInteger rHi = ab[1].multiply(s).subtract(b2).divide(n);
                for (BigInteger r = rLo; r.compareTo(rHi) <= 0; r = r.add(one)) {
                    BigInteger lo = ab[0].max(ceil(b2.add(r.multiply(n)), s));
                    BigInteger hi = ab[1].min(
                        b3.subtract(one).add(r.multiply(n)).divide(s));
                    if (lo.compareTo(hi) <= 0) next.add(new BigInteger[] {lo, hi});
                }
            }
            m = next;
            if (round == 1 || round % 200 == 0 || m.size() == 1
                    && m.get(0)[1].subtract(m.get(0)[0]).bitLength() < 2) {
                BigInteger w = m.get(0)[1].subtract(m.get(0)[0]);
                IO.println(("round %4d: %,9d queries, %d interval(s),"
                    + " width %4d bits").formatted(round, queries, m.size(),
                    w.bitLength()));
            }
            if (m.size() == 1 && m.get(0)[0].equals(m.get(0)[1])) {
                return m.get(0)[0];                      // step 4: done
            }
            if (m.size() > 1) {                          // step 2b
                s = s.add(one);
                while (!tryS(c0, s)) s = s.add(one);
            } else {                                     // step 2c
                BigInteger a = m.get(0)[0], bb = m.get(0)[1];
                BigInteger r = ceil(two.multiply(bb.multiply(s).subtract(b2)), n);
                search:
                for (;; r = r.add(one)) {
                    BigInteger sLo = ceil(b2.add(r.multiply(n)), bb);
                    BigInteger sHi = b3.add(r.multiply(n)).divide(a);
                    for (s = sLo; s.compareTo(sHi) <= 0; s = s.add(one)) {
                        if (tryS(c0, s)) break search;
                    }
                }
            }
            round++;
        }
    }

    static void main() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(1024);
        KeyPair pair = gen.generateKeyPair();
        n = ((RSAPublicKey) pair.getPublic()).getModulus();
        e = ((RSAPublicKey) pair.getPublic()).getPublicExponent();
        k = (n.bitLength() + 7) / 8;
        server = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        server.init(Cipher.DECRYPT_MODE, pair.getPrivate());

        // the victim wraps an AES key; the attacker records the ciphertext
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(128);
        byte[] key = aes.generateKey().getEncoded();
        Cipher client = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        client.init(Cipher.ENCRYPT_MODE, pair.getPublic());
        BigInteger c0 = new BigInteger(1, client.doFinal(key));

        long start = System.nanoTime();
        byte[] block = toBytes(attack(c0));
        long secs = (System.nanoTime() - start) / 1_000_000_000L;
        byte[] found = Arrays.copyOfRange(block, k - 16, k);
        IO.println("block starts %02x %02x, AES key recovered: %b".formatted(
            block[0], block[1], Arrays.equals(found, key)));
        IO.println("%,d oracle queries in %d s".formatted(queries, secs));
    }
}
