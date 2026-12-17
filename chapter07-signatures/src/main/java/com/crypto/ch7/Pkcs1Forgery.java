package com.crypto.ch7;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;

/** Bleichenbacher's 2006 forgery: e = 3 and a verifier that skips bytes. */
class Pkcs1Forgery {
    static final byte[] PREFIX = HexFormat.of().parseHex(
        "3031300d060960864801650304020105000420");

    /** A flawed check: skips the FF bytes, compares DigestInfo, ignores the rest. */
    static boolean looseVerify(RSAPublicKey key, byte[] data, byte[] sig)
            throws Exception {
        BigInteger s = new BigInteger(1, sig);
        byte[] em = i2osp(s.modPow(key.getPublicExponent(), key.getModulus()),
            sig.length);
        if (em[0] != 0 || em[1] != 1) return false;
        int i = 2;
        while (em[i] == (byte) 0xff) i++;          // how many FF? not checked
        if (em[i++] != 0) return false;
        int end = i + PREFIX.length;
        if (!Arrays.equals(em, i, end, PREFIX, 0, PREFIX.length)) return false;
        byte[] h = MessageDigest.getInstance("SHA-256").digest(data);
        return Arrays.equals(em, end, end + 32, h, 0, 32);   // and after H?
    }

    /** The smallest r with r^3 >= x, by Newton's method. */
    static BigInteger cubeRootUp(BigInteger x) {
        BigInteger three = BigInteger.valueOf(3);
        BigInteger r = BigInteger.ONE.shiftLeft(x.bitLength() / 3 + 1);
        while (true) {
            BigInteger next = r.shiftLeft(1).add(x.divide(r.multiply(r)))
                .divide(three);                     // (2r + x / r^2) / 3
            if (next.compareTo(r) >= 0) break;
            r = next;
        }
        return r.pow(3).equals(x) ? r : r.add(BigInteger.ONE);
    }

    static byte[] i2osp(BigInteger x, int k) {
        byte[] num = x.toByteArray();
        byte[] out = new byte[k];
        int len = Math.min(num.length, k);
        System.arraycopy(num, num.length - len, out, k - len, len);
        return out;
    }

    static void main() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        BigInteger three = RSAKeyGenParameterSpec.F0;       // public exponent 3
        generator.initialize(new RSAKeyGenParameterSpec(3072, three));
        KeyPair pair = generator.generateKeyPair();
        RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
        int k = 384;
        byte[] data = "Pay 1000 euros to Mallory".getBytes();

        // the forger: 00 01 FF 00 || DigestInfo || H || garbage, no private key
        byte[] em = new byte[k];
        em[1] = 0x01;
        em[2] = (byte) 0xff;
        System.arraycopy(PREFIX, 0, em, 4, PREFIX.length);
        byte[] h = MessageDigest.getInstance("SHA-256").digest(data);
        System.arraycopy(h, 0, em, 4 + PREFIX.length, h.length);
        int used = 4 + PREFIX.length + h.length;
        BigInteger s = cubeRootUp(new BigInteger(1, em));
        byte[] forged = i2osp(s, k);

        BigInteger cube = s.pow(3);
        IO.println("e = " + pub.getPublicExponent() + ", n has "
            + pub.getModulus().bitLength() + " bits");
        IO.println("s^3 < n, no reduction mod n : "
            + (cube.compareTo(pub.getModulus()) < 0));
        IO.println("first " + used + " bytes of s^3 match : "
            + Arrays.equals(i2osp(cube, k), 0, used, em, 0, used));
        IO.println("garbage after the hash      : " + (k - used) + " bytes");
        IO.println("loose verifier accepts      : "
            + looseVerify(pub, data, forged));

        Signature rsa = Signature.getInstance("SHA256withRSA");
        rsa.initVerify(pub);
        rsa.update(data);
        IO.println("JDK verifier accepts        : " + rsa.verify(forged));
    }
}
