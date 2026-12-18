package com.crypto.ch8;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** RSA-OAEP key wrapping with the JDK, unwrapped again by hand. */
class OaepByHand {
    /** MGF1 (RFC 8017, B.2.1): SHA-256(seed || counter), repeated. */
    static byte[] mgf1(byte[] seed, int len) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] out = new byte[len];
        for (int i = 0, pos = 0; pos < len; i++, pos += 32) {
            sha.update(seed);
            sha.update(new byte[] {(byte) (i >>> 24), (byte) (i >>> 16),
                (byte) (i >>> 8), (byte) i});
            byte[] h = sha.digest();
            System.arraycopy(h, 0, out, pos, Math.min(32, len - pos));
        }
        return out;
    }

    static void xor(byte[] data, byte[] mask) {
        for (int i = 0; i < data.length; i++) data[i] ^= mask[i];
    }

    /** RSA decryption, then EME-OAEP decoding (RFC 8017, 7.1.2). */
    static byte[] unwrapByHand(RSAPrivateKey key, byte[] c, byte[] label)
            throws Exception {
        int k = (key.getModulus().bitLength() + 7) / 8, h = 32;
        BigInteger m = new BigInteger(1, c).modPow(key.getPrivateExponent(),
            key.getModulus());
        byte[] raw = m.toByteArray(), em = new byte[k];
        System.arraycopy(raw, 0, em, k - raw.length, raw.length);
        byte[] seed = Arrays.copyOfRange(em, 1, 1 + h);
        byte[] db = Arrays.copyOfRange(em, 1 + h, k);
        xor(seed, mgf1(db, h));                        // seed = maskedSeed ^ MGF(DB)
        xor(db, mgf1(seed, k - h - 1));                // DB = maskedDB ^ MGF(seed)
        byte[] lHash = MessageDigest.getInstance("SHA-256").digest(label);
        int one = h;
        while (db[one] == 0) one++;                    // skip the zero padding PS
        if (em[0] != 0 || db[one] != 1
                || !MessageDigest.isEqual(lHash, Arrays.copyOf(db, h))) {
            throw new IllegalArgumentException("decryption error");
        }
        return Arrays.copyOfRange(db, one + 1, db.length);
    }

    static void main() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(3072);
        KeyPair pair = gen.generateKeyPair();
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        SecretKey key = aes.generateKey();
        byte[] label = "backup key v2".getBytes(StandardCharsets.UTF_8);

        OAEPParameterSpec spec = new OAEPParameterSpec("SHA-256", "MGF1",
            MGF1ParameterSpec.SHA256, new PSource.PSpecified(label));
        Cipher wrap = Cipher.getInstance("RSA/ECB/OAEPPadding");
        wrap.init(Cipher.WRAP_MODE, pair.getPublic(), spec);
        byte[] c1 = wrap.wrap(key);
        byte[] c2 = wrap.wrap(key);
        IO.println("wrapped key        : " + c1.length + " bytes");
        IO.println("same key, same c   : " + Arrays.equals(c1, c2));
        byte[] byHand = unwrapByHand((RSAPrivateKey) pair.getPrivate(), c1, label);
        IO.println("by hand = AES key  : "
            + Arrays.equals(byHand, key.getEncoded()));
        try {
            unwrapByHand((RSAPrivateKey) pair.getPrivate(), c1, new byte[0]);
        } catch (IllegalArgumentException ex) {
            IO.println("wrong label        : " + ex.getMessage());
        }

        // The same transformation name, two providers, two different MGF1 hashes
        String name = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
        Provider bc = new BouncyCastleProvider();
        Cipher jdk = Cipher.getInstance(name);
        jdk.init(Cipher.WRAP_MODE, pair.getPublic());
        IO.println("JDK MGF1 hash      : " + mgfHash(jdk));
        Cipher bcCipher = Cipher.getInstance(name, bc);
        bcCipher.init(Cipher.WRAP_MODE, pair.getPublic());
        IO.println("BC MGF1 hash       : " + mgfHash(bcCipher));
        byte[] fromJdk = jdk.wrap(key);
        Cipher bcUnwrap = Cipher.getInstance(name, bc);
        bcUnwrap.init(Cipher.UNWRAP_MODE, pair.getPrivate());
        try {
            Key k = bcUnwrap.unwrap(fromJdk, "AES", Cipher.SECRET_KEY);
            IO.println("BC unwraps JDK     : " + k.equals(key));
        } catch (Exception ex) {
            IO.println("BC unwraps JDK     : " + ex.getMessage());
        }
    }

    static String mgfHash(Cipher c) throws Exception {
        OAEPParameterSpec p =
            c.getParameters().getParameterSpec(OAEPParameterSpec.class);
        return ((MGF1ParameterSpec) p.getMGFParameters()).getDigestAlgorithm();
    }
}
