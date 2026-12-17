package com.crypto.ch7;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

/** Rough speed of signing and verifying, in operations per second. */
class SignSpeed {
    static void time(String name, String keyAlg, Object init, String sigAlg)
            throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(keyAlg);
        if (init instanceof Integer bits) generator.initialize(bits);
        if (init instanceof String curve) {
            generator.initialize(new ECGenParameterSpec(curve));
        }
        KeyPair pair = generator.generateKeyPair();
        Signature s = Signature.getInstance(sigAlg);
        if (sigAlg.equals("RSASSA-PSS")) {
            s.setParameter(new PSSParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        }
        byte[] data = new byte[1024];
        byte[] sig = null;
        double signs = 0, verifies = 0;
        for (int round = 0; round < 2; round++) {               // round 0 warms up
            long end = System.nanoTime() + 1_000_000_000L, n = 0;
            while (System.nanoTime() < end) {
                s.initSign(pair.getPrivate());
                s.update(data);
                sig = s.sign();
                n++;
            }
            signs = n;
            end = System.nanoTime() + 1_000_000_000L;
            n = 0;
            while (System.nanoTime() < end) {
                s.initVerify(pair.getPublic());
                s.update(data);
                s.verify(sig);
                n++;
            }
            verifies = n;
        }
        IO.println("%-14s sign %6.0f/s  verify %6.0f/s  signature %4d bytes".formatted(
            name, signs, verifies, sig.length));
    }

    static void main() throws Exception {
        time("RSA-2048 PSS", "RSA", 2048, "RSASSA-PSS");
        time("RSA-3072 PSS", "RSA", 3072, "RSASSA-PSS");
        time("ECDSA P-256", "EC", "secp256r1", "SHA256withECDSA");
        time("ECDSA P-384", "EC", "secp384r1", "SHA384withECDSA");
        time("Ed25519", "Ed25519", null, "Ed25519");
        time("Ed448", "Ed448", null, "Ed448");
        time("ML-DSA-65", "ML-DSA-65", null, "ML-DSA-65");
    }
}
