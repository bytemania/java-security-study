package com.crypto.ch7;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.HexFormat;

/** Opens an RSA PKCS#1 v1.5 signature with the public key and shows the inside. */
class RsaPkcs1 {
    static void main() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        byte[] data = "hello".getBytes();

        Signature rsa = Signature.getInstance("SHA256withRSA");
        rsa.initSign(pair.getPrivate());
        rsa.update(data);
        byte[] sig = rsa.sign();

        // "decrypt" with the public key: EM = s^e mod n
        RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
        BigInteger s = new BigInteger(1, sig);
        BigInteger m = s.modPow(pub.getPublicExponent(), pub.getModulus());
        byte[] num = m.toByteArray();
        byte[] em = new byte[sig.length];
        System.arraycopy(num, 0, em, em.length - num.length, num.length);

        HexFormat hex = HexFormat.of();
        int ff = 2;
        while (em[ff] == (byte) 0xff) ff++;
        IO.println("EM length    : " + em.length + " bytes");
        IO.println("start        : " + hex.formatHex(em, 0, 2));
        IO.println("0xff padding : " + (ff - 2) + " bytes, then "
            + hex.formatHex(em, ff, ff + 1));
        IO.println("DigestInfo   : "
            + hex.formatHex(em, ff + 1, em.length - 32));
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(data);
        IO.println("hash matches : "
            + Arrays.equals(hash, Arrays.copyOfRange(em, em.length - 32, em.length)));
    }
}
