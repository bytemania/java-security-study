package com.crypto.ch7;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;

/** ML-DSA-65 key generation in the JDK, checked against a NIST ACVP vector. */
class MlDsaKeyGen {
    /** Hands out a fixed seed instead of random bytes. */
    static class FixedSeed extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final byte[] seed;

        FixedSeed(byte[] seed) { this.seed = seed; }

        @Override
        public void nextBytes(byte[] bytes) {
            System.arraycopy(seed, 0, bytes, 0, bytes.length);
        }
    }

    static byte[] publicKey(byte[] seed) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA");
        generator.initialize(new NamedParameterSpec("ML-DSA-65"),
            new FixedSeed(seed));
        byte[] x509 = generator.generateKeyPair().getPublic().getEncoded();
        return Arrays.copyOfRange(x509, x509.length - 1952, x509.length);
    }

    static void main() throws Exception {
        HexFormat hex = HexFormat.of();
        // ACVP ML-DSA keyGen (FIPS 204), ML-DSA-65, test case 26
        byte[] xi = hex.parseHex(
            "89FA68C4FB91EF4B99881FEEC9C101B9B58387D20AC49067FCD0948EE63ABDF7");
        String expected =                // SHA-256 of the vector's public key
            "2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7";

        byte[] pk = publicKey(xi);
        byte[] rho = Arrays.copyOf(pk, 32);
        IO.println("Public key: " + pk.length + " bytes = rho (32) + t1 ("
            + (pk.length - 32) + " = 6 x 256 x 10 bits / 8)");
        IO.println("rho starts " + hex.formatHex(rho, 0, 8));
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(pk);
        IO.println("Matches the ACVP vector: "
            + expected.equals(hex.formatHex(digest)));
        IO.println("Same seed, same key: "
            + Arrays.equals(pk, publicKey(xi)));
        xi[0] ^= 1;
        IO.println("One seed bit changed, same rho: "
            + Arrays.equals(rho, Arrays.copyOf(publicKey(xi), 32)));
    }
}
