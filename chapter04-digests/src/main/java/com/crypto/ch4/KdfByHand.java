package com.crypto.ch4;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import org.bouncycastle.crypto.agreement.kdf.ConcatenationKDFGenerator;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.KDF2BytesGenerator;
import org.bouncycastle.crypto.params.KDFParameters;

/** The two counter-based KDFs written by hand (educational only), checked against Bouncy Castle. */
public class KdfByHand {
    static void main() throws Exception {
        byte[] z = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f");  // shared secret
        byte[] info = "example context".getBytes(StandardCharsets.US_ASCII);
        int keyLen = 48;                                                      // more than one digest

        byte[] x963 = x963(z, info, keyLen);
        byte[] oneStep = oneStep(z, info, keyLen);

        byte[] bcX963 = new byte[keyLen];
        KDF2BytesGenerator kdf2 = new KDF2BytesGenerator(new SHA256Digest());
        kdf2.init(new KDFParameters(z, info));
        kdf2.generateBytes(bcX963, 0, keyLen);

        byte[] bcOneStep = new byte[keyLen];
        ConcatenationKDFGenerator concat = new ConcatenationKDFGenerator(new SHA256Digest());
        concat.init(new KDFParameters(z, info));
        concat.generateBytes(bcOneStep, 0, keyLen);

        print("X9.63    ", x963);
        print("one-step ", oneStep);
        IO.println("X9.63 matches Bouncy Castle    : " + Arrays.equals(x963, bcX963));
        IO.println("one-step matches Bouncy Castle : " + Arrays.equals(oneStep, bcOneStep));
    }

    static void print(String label, byte[] key) {
        String hex = HexFormat.of().formatHex(key);
        IO.println(label + ": " + hex.substring(0, 48));
        IO.println(" ".repeat(label.length() + 2) + hex.substring(48));
    }

    /** X9.63: K_i = H(Z || counter || info), the counter starts at 1. */
    static byte[] x963(byte[] z, byte[] info, int keyLen) throws Exception {
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        for (int counter = 1; result.size() < keyLen; counter++) {
            h.update(z);
            h.update(ByteBuffer.allocate(4).putInt(counter).array());   // 4 bytes, big endian
            h.update(info);
            result.write(h.digest());
        }
        return Arrays.copyOf(result.toByteArray(), keyLen);
    }

    /** One-step KDF of SP 800-56C: K_i = H(counter || Z || info), the counter starts at 1. */
    static byte[] oneStep(byte[] z, byte[] info, int keyLen) throws Exception {
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        for (int counter = 1; result.size() < keyLen; counter++) {
            h.update(ByteBuffer.allocate(4).putInt(counter).array());
            h.update(z);
            h.update(info);
            result.write(h.digest());
        }
        return Arrays.copyOf(result.toByteArray(), keyLen);
    }
}
