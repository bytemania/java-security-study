package com.crypto.ch7;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Arrays;
import java.util.HexFormat;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** SLH-DSA key generation in Bouncy Castle, checked against a NIST ACVP vector. */
class SlhDsaKeyGen {
    /** Hands out SK.seed, SK.prf and PK.seed in turn instead of random bytes. */
    static class FixedSeeds extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final byte[][] seeds;
        private int next;

        FixedSeeds(byte[]... seeds) { this.seeds = seeds; }

        @Override
        public void nextBytes(byte[] bytes) {
            System.arraycopy(seeds[next++], 0, bytes, 0, bytes.length);
        }
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        HexFormat hex = HexFormat.of();
        // ACVP SLH-DSA keyGen (FIPS 205), SLH-DSA-SHA2-128s, test case 1
        byte[] skSeed = hex.parseHex("1010A04FBDBBE331EF54E52B4E58BCB0");
        byte[] skPrf = hex.parseHex("0A7334AC5998AF386CD155D989D6246C");
        byte[] pkSeed = hex.parseHex("50DB57E8F03F02B7C670E4611F07C8CF");
        byte[] pkRoot = hex.parseHex("3C91E93CD3E8586312337465D64B2056");

        KeyPairGenerator generator = KeyPairGenerator.getInstance("SLH-DSA", "BC");
        generator.initialize(SLHDSAParameterSpec.slh_dsa_sha2_128s,
            new FixedSeeds(skSeed, skPrf, pkSeed));
        long start = System.nanoTime();
        KeyPair pair = generator.generateKeyPair();
        long ms = (System.nanoTime() - start) / 1_000_000;
        byte[] pk = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded())
            .getPublicKeyData().getOctets();

        IO.println("Public key: " + pk.length + " bytes = PK.seed + PK.root");
        IO.println("PK.seed is the input seed: "
            + Arrays.equals(pkSeed, Arrays.copyOf(pk, 16)));
        IO.println("PK.root matches the ACVP vector: "
            + Arrays.equals(pkRoot, Arrays.copyOfRange(pk, 16, 32)));
        IO.println("Private key: " + pair.getPrivate().getEncoded().length
            + " bytes encoded; key generation " + ms + " ms");
    }
}
