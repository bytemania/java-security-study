package com.crypto.ch7;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;

/** RSA-PSS in the JDK, and the EMSA-PSS check done by hand. */
class RsaPss {
    static final PSSParameterSpec PSS = new PSSParameterSpec(
        "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32,
        PSSParameterSpec.TRAILER_FIELD_BC);

    /** MGF1: SHA-256(seed || counter) for counter = 0, 1, ... */
    static byte[] mgf1(byte[] seed, int length) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] out = new byte[length];
        for (int c = 0, pos = 0; pos < length; c++, pos += 32) {
            sha.update(seed);
            sha.update(new byte[] {
                (byte) (c >>> 24), (byte) (c >>> 16), (byte) (c >>> 8), (byte) c});
            byte[] block = sha.digest();
            System.arraycopy(block, 0, out, pos, Math.min(32, length - pos));
        }
        return out;
    }

    static boolean verifyByHand(RSAPublicKey key, byte[] data, byte[] sig)
            throws Exception {
        int emBits = key.getModulus().bitLength() - 1;
        int emLen = (emBits + 7) / 8;
        BigInteger m = new BigInteger(1, sig)
            .modPow(key.getPublicExponent(), key.getModulus());
        byte[] num = m.toByteArray();
        byte[] em = new byte[emLen];
        int len = Math.min(num.length, emLen);
        System.arraycopy(num, num.length - len, em, emLen - len, len);
        if (em[emLen - 1] != (byte) 0xbc) return false;               // trailer

        byte[] maskedDb = Arrays.copyOfRange(em, 0, emLen - 33);
        byte[] h = Arrays.copyOfRange(em, emLen - 33, emLen - 1);
        byte[] db = mgf1(h, maskedDb.length);
        for (int i = 0; i < db.length; i++) db[i] ^= maskedDb[i];
        db[0] &= (byte) (0xff >>> (8 * emLen - emBits));   // clear top bits

        int one = db.length - 32 - 1;                      // 00 .. 00 01 salt
        for (int i = 0; i < one; i++) if (db[i] != 0) return false;
        if (db[one] != 1) return false;
        byte[] salt = Arrays.copyOfRange(db, one + 1, db.length);

        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        // M' = 8 zero bytes || mHash || salt
        sha.update(new byte[8]);
        sha.update(MessageDigest.getInstance("SHA-256").digest(data));
        sha.update(salt);
        return MessageDigest.isEqual(h, sha.digest());
    }

    static void main() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSASSA-PSS");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();
        byte[] data = "hello".getBytes();

        Signature pss = Signature.getInstance("RSASSA-PSS");
        pss.setParameter(PSS);
        byte[][] sigs = new byte[2][];
        for (int i = 0; i < 2; i++) {
            pss.initSign(pair.getPrivate());
            pss.update(data);
            sigs[i] = pss.sign();
        }
        IO.println("signature length : " + sigs[0].length + " bytes");
        IO.println("two signatures   : same = "
            + Arrays.equals(sigs[0], sigs[1]));

        pss.initVerify(pair.getPublic());
        pss.update(data);
        IO.println("JDK verify       : " + pss.verify(sigs[0]));
        RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
        IO.println("by hand, both    : "
            + (verifyByHand(pub, data, sigs[0]) && verifyByHand(pub, data, sigs[1])));
        IO.println("by hand, changed : "
            + verifyByHand(pub, "hellO".getBytes(), sigs[0]));
    }
}
