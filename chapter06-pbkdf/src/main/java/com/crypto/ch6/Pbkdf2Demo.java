package com.crypto.ch6;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;

/** PBKDF2-HMAC-SHA-256 three ways: the JDK, written out with HMAC, and Bouncy Castle. */
public class Pbkdf2Demo {
    static final HexFormat HEX = HexFormat.of();

    /** The JDK: no provider needed. */
    static byte[] jdk(char[] password, byte[] salt, int iterations, int bits) throws GeneralSecurityException {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return f.generateSecret(new PBEKeySpec(password, salt, iterations, bits)).getEncoded();
    }

    /** Written out: T_i = U_1 xor U_2 xor ... xor U_c, with U_1 = HMAC(P, salt || i), U_j = HMAC(P, U_(j-1)). */
    static byte[] byHand(byte[] password, byte[] salt, int iterations, int length) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(password, "HmacSHA256"));
        byte[] out = new byte[length];
        for (int block = 1, pos = 0; pos < length; block++) {
            mac.update(salt);
            mac.update(ByteBuffer.allocate(4).putInt(block).array());      // INT(i), big-endian
            byte[] u = mac.doFinal();                                     // U_1
            byte[] t = u.clone();
            for (int j = 2; j <= iterations; j++) {
                u = mac.doFinal(u);                                       // U_j
                for (int k = 0; k < t.length; k++) t[k] ^= u[k];
            }
            int n = Math.min(t.length, length - pos);
            System.arraycopy(t, 0, out, pos, n);
            pos += n;
        }
        return out;
    }

    /** Bouncy Castle low-level API; the digest selects the HMAC. */
    static byte[] bc(char[] password, byte[] salt, int iterations, int bits) {
        PKCS5S2ParametersGenerator g = new PKCS5S2ParametersGenerator(new SHA256Digest());
        g.init(PKCS5S2ParametersGenerator.PKCS5PasswordToUTF8Bytes(password), salt, iterations);
        return ((KeyParameter) g.generateDerivedParameters(bits)).getKey();
    }

    static void main() throws Exception {
        char[] pw = "correct horse".toCharArray();
        byte[] salt = HEX.parseHex("000102030405060708090a0b0c0d0e0f");
        int c = 10_000;
        byte[] a = jdk(pw, salt, c, 256);
        byte[] b = byHand("correct horse".getBytes(java.nio.charset.StandardCharsets.UTF_8), salt, c, 32);
        byte[] d = bc(pw, salt, c, 256);
        IO.println("JDK       : " + HEX.formatHex(a));
        IO.println("by hand   : " + HEX.formatHex(b));
        IO.println("BC        : " + HEX.formatHex(d));
        IO.println("all equal : " + (java.util.Arrays.equals(a, b) && java.util.Arrays.equals(a, d)));

        // Test vector from RFC 7914, section 11: P = "passwd", S = "salt", c = 1, dkLen = 64
        byte[] rfc = byHand("passwd".getBytes(), "salt".getBytes(), 1, 64);
        IO.println("RFC 7914  : " + HEX.formatHex(rfc).startsWith("55ac046e56e3089fec1691c22544b605"));

        // A different password gives an unrelated key, a different salt does too
        IO.println("other pw  : " + HEX.formatHex(jdk("correct horsf".toCharArray(), salt, c, 256)));
        byte[] salt2 = salt.clone(); salt2[0] ^= 1;
        IO.println("other salt: " + HEX.formatHex(jdk(pw, salt2, c, 256)));
    }
}
