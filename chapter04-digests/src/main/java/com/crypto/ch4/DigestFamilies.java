package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

/** The first 16 bytes of the digests of "abc", with the algorithms of the JDK. */
public class DigestFamilies {
    static void main() throws Exception {
        byte[] abc = "abc".getBytes(StandardCharsets.US_ASCII);
        String[] names = {"MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512",
                          "SHA-512/256", "SHA3-256", "SHA3-512"};
        for (String name : names) {
            MessageDigest digest = MessageDigest.getInstance(name);
            byte[] result = digest.digest(abc);
            IO.println("%-12s %3d bits  %s".formatted(name, result.length * 8,
                    HexFormat.of().formatHex(result, 0, 16) + "..."));
        }
    }
}
