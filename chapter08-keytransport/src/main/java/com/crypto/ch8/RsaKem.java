package com.crypto.ch8;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jcajce.spec.KTSParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** RSA-KEM key transport (SP 800-56B, RFC 9690) with JDK parts, and with BC. */
class RsaKem {
    static final byte[] OTHER_INFO =
        "RsaKem example".getBytes(StandardCharsets.UTF_8);

    /** One-step KDF of SP 800-56C (KDF3): SHA-256(counter || Z || OtherInfo). */
    static byte[] kdf(byte[] z, byte[] otherInfo) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(new byte[] {0, 0, 0, 1});            // 32 bytes need one block
        sha.update(z);
        sha.update(otherInfo);
        return sha.digest();
    }

    /** Wraps cek for the holder of pub: RSA(z) || AES-KW(KDF(z), cek). */
    static byte[] wrap(PublicKey pub, SecretKey cek) throws Exception {
        BigInteger n = ((RSAPublicKey) pub).getModulus();
        int k = (n.bitLength() + 7) / 8;
        BigInteger z;
        do {                                            // z uniform in [0, n)
            z = new BigInteger(n.bitLength(), new SecureRandom());
        } while (z.compareTo(n) >= 0);
        byte[] zBytes = toBytes(z, k);
        Cipher rsa = Cipher.getInstance("RSA/ECB/NoPadding");   // raw z^e mod n
        rsa.init(Cipher.ENCRYPT_MODE, pub);
        byte[] c = rsa.doFinal(zBytes);
        Cipher kw = Cipher.getInstance("AES/KW/NoPadding");
        kw.init(Cipher.WRAP_MODE, new SecretKeySpec(kdf(zBytes, OTHER_INFO), "AES"));
        byte[] wrapped = kw.wrap(cek);
        byte[] out = Arrays.copyOf(c, k + wrapped.length);
        System.arraycopy(wrapped, 0, out, k, wrapped.length);
        return out;
    }

    static Key unwrap(PrivateKey priv, byte[] in, int k) throws Exception {
        Cipher rsa = Cipher.getInstance("RSA/ECB/NoPadding");
        rsa.init(Cipher.DECRYPT_MODE, priv);
        byte[] zBytes = toBytes(new BigInteger(1,
            rsa.doFinal(Arrays.copyOf(in, k))), k);
        Cipher kw = Cipher.getInstance("AES/KW/NoPadding");
        SecretKeySpec kek = new SecretKeySpec(kdf(zBytes, OTHER_INFO), "AES");
        kw.init(Cipher.UNWRAP_MODE, kek);
        return kw.unwrap(Arrays.copyOfRange(in, k, in.length), "AES",
            Cipher.SECRET_KEY);
    }

    static byte[] toBytes(BigInteger x, int k) {
        byte[] raw = x.toByteArray(), out = new byte[k];
        int len = Math.min(raw.length, k);
        System.arraycopy(raw, raw.length - len, out, k - len, len);
        return out;
    }

    static void main() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(3072);
        KeyPair pair = gen.generateKeyPair();
        int k = 384;
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        SecretKey cek = aes.generateKey();

        byte[] mine = wrap(pair.getPublic(), cek);
        IO.println("JDK parts: " + mine.length + " bytes = " + k
            + " (RSA) + " + (mine.length - k) + " (AES-KW)");
        IO.println("JDK parts unwrap  : "
            + unwrap(pair.getPrivate(), mine, k).equals(cek));

        // Bouncy Castle: the same scheme as one Cipher, KDF3 with SHA-256 by default
        KTSParameterSpec spec =
            new KTSParameterSpec.Builder("AESWrap", 256, OTHER_INFO).build();
        Cipher bc = Cipher.getInstance("RSA-KTS-KEM-KWS", new BouncyCastleProvider());
        bc.init(Cipher.UNWRAP_MODE, pair.getPrivate(), spec);
        IO.println("BC unwraps JDK    : "
            + bc.unwrap(mine, "AES", Cipher.SECRET_KEY).equals(cek));
        bc.init(Cipher.WRAP_MODE, pair.getPublic(), spec);
        byte[] theirs = bc.wrap(cek);
        IO.println("JDK unwraps BC    : "
            + unwrap(pair.getPrivate(), theirs, k).equals(cek));
    }
}
