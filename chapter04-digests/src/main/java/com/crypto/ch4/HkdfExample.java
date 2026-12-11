package com.crypto.ch4;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.KDF;
import javax.crypto.Mac;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

/** HKDF-SHA-256 three ways, with test case 1 of RFC 5869. */
public class HkdfExample {
    static void main() throws Exception {
        HexFormat hex = HexFormat.of();
        byte[] ikm = new byte[22];
        Arrays.fill(ikm, (byte) 0x0b);
        byte[] salt = hex.parseHex("000102030405060708090a0b0c");
        byte[] info = hex.parseHex("f0f1f2f3f4f5f6f7f8f9");
        int length = 42;

        byte[] byHand = hkdf(salt, ikm, info, length);

        KDF jdkKdf = KDF.getInstance("HKDF-SHA256");
        byte[] jdk = jdkKdf.deriveData(
                HKDFParameterSpec.ofExtract().addIKM(ikm).addSalt(salt).thenExpand(info, length));

        byte[] bc = new byte[length];
        HKDFBytesGenerator generator = new HKDFBytesGenerator(new SHA256Digest());
        generator.init(new HKDFParameters(ikm, salt, info));
        generator.generateBytes(bc, 0, length);

        IO.println("by hand       : " + hex.formatHex(byHand));
        IO.println("JDK KDF       : " + hex.formatHex(jdk));
        IO.println("Bouncy Castle : " + hex.formatHex(bc));
        IO.println("all equal     : " + (Arrays.equals(byHand, jdk) && Arrays.equals(jdk, bc)));
    }

    static byte[] hkdf(byte[] salt, byte[] ikm, byte[] info, int length) throws Exception {
        // Extract: PRK = HMAC(salt, IKM)
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);

        // Expand: T(i) = HMAC(PRK, T(i-1) || info || i)
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        ByteArrayOutputStream okm = new ByteArrayOutputStream();
        byte[] previous = new byte[0];
        for (int i = 1; okm.size() < length; i++) {
            mac.update(previous);
            mac.update(info);
            mac.update((byte) i);
            previous = mac.doFinal();
            okm.write(previous);
        }
        return Arrays.copyOf(okm.toByteArray(), length);
    }
}
