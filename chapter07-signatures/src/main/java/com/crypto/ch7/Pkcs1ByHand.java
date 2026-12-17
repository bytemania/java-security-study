package com.crypto.ch7;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPrivateCrtKey;
import java.util.Arrays;
import java.util.HexFormat;

/** RSASSA-PKCS1-v1_5 by hand with the CRT, against the JDK; then a fault. */
class Pkcs1ByHand {
    // DER of DigestInfo for SHA-256, up to the 32 bytes of the hash (RFC 8017, 9.2)
    static final byte[] PREFIX = HexFormat.of().parseHex(
        "3031300d060960864801650304020105000420");

    /** EMSA-PKCS1-v1_5: EM = 00 01 FF..FF 00 || DigestInfo prefix || H */
    static byte[] encode(byte[] message, int k) throws Exception {
        byte[] h = MessageDigest.getInstance("SHA-256").digest(message);
        int tLen = PREFIX.length + h.length;
        if (k < tLen + 11) throw new IllegalArgumentException("modulus too short");
        byte[] em = new byte[k];
        em[1] = 0x01;
        Arrays.fill(em, 2, k - tLen - 1, (byte) 0xff);  // then one 00 byte
        System.arraycopy(PREFIX, 0, em, k - tLen, PREFIX.length);
        System.arraycopy(h, 0, em, k - h.length, h.length);
        return em;
    }

    /** RSASP1 with the CRT: two half-size powers joined by Garner's formula. */
    static BigInteger signCrt(BigInteger m, RSAPrivateCrtKey key, boolean fault) {
        BigInteger p = key.getPrimeP();
        BigInteger q = key.getPrimeQ();
        BigInteger sp = m.modPow(key.getPrimeExponentP(), p);
        BigInteger sq = m.modPow(key.getPrimeExponentQ(), q);
        if (fault) sp = sp.flipBit(0);                   // one bit goes wrong
        BigInteger h = sp.subtract(sq).multiply(key.getCrtCoefficient()).mod(p);
        return sq.add(q.multiply(h));
    }

    /** I2OSP: the integer as exactly k big-endian bytes. */
    static byte[] i2osp(BigInteger x, int k) {
        byte[] num = x.toByteArray();
        byte[] out = new byte[k];
        int len = Math.min(num.length, k);
        System.arraycopy(num, num.length - len, out, k - len, len);
        return out;
    }

    static void main() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        RSAPrivateCrtKey key = (RSAPrivateCrtKey) pair.getPrivate();
        BigInteger n = key.getModulus();
        int k = (n.bitLength() + 7) / 8;
        byte[] data = "hello".getBytes();

        BigInteger m = new BigInteger(1, encode(data, k));   // OS2IP
        BigInteger s = signCrt(m, key, false);
        BigInteger d = key.getPrivateExponent();
        IO.println("CRT result = m^d mod n  : " + s.equals(m.modPow(d, n)));

        Signature rsa = Signature.getInstance("SHA256withRSA");
        rsa.initSign(key);
        rsa.update(data);
        byte[] jdk = rsa.sign();
        boolean same = Arrays.equals(i2osp(s, k), jdk);
        IO.println("by hand = JDK signature : " + same);

        // a fault in the half mod p: the result is still right modulo q
        BigInteger bad = signCrt(m, key, true);
        rsa.initVerify(pair.getPublic());
        rsa.update(data);
        IO.println("faulty signature valid  : " + rsa.verify(i2osp(bad, k)));
        BigInteger e = key.getPublicExponent();
        BigInteger g = bad.modPow(e, n).subtract(m).gcd(n);
        IO.println("gcd(s'^e - m, n) = q    : " + g.equals(key.getPrimeQ()));
    }
}
