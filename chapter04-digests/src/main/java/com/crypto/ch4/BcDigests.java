package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Security;
import java.util.HexFormat;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Digests that the JDK does not offer, from Bouncy Castle. */
public class BcDigests {
    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        byte[] abc = "abc".getBytes(StandardCharsets.US_ASCII);
        String[] names = {"SHA3-256", "KECCAK-256", "BLAKE2B-256", "BLAKE3-256",
                          "RIPEMD160", "WHIRLPOOL", "SM3", "SHAKE256-512"};
        for (String name : names) {
            MessageDigest digest = MessageDigest.getInstance(name, "BC");
            byte[] result = digest.digest(abc);
            IO.println("%-12s %3d bits  %s".formatted(name, result.length * 8,
                    HexFormat.of().formatHex(result, 0, 16) + "..."));
        }
    }
}
