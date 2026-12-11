package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** The simplest use of a MessageDigest. */
public class DigestExample {
    static void main() throws NoSuchAlgorithmException {
        byte[] data = "Hello World!".getBytes(StandardCharsets.UTF_8);
        IO.println(HexFormat.of().formatHex(computeDigest("SHA-256", data)));
    }

    /** Return the digest of data computed with the named algorithm. */
    static byte[] computeDigest(String name, byte[] data) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance(name);
        digest.update(data);
        return digest.digest();
    }
}
