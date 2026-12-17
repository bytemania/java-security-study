package com.crypto.ch7;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Signature;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** ML-DSA from the JDK and SLH-DSA from Bouncy Castle: key and signature sizes. */
class PostQuantum {
    static void show(String algorithm, Provider provider) throws Exception {
        KeyPairGenerator generator = provider == null
            ? KeyPairGenerator.getInstance(algorithm)
            : KeyPairGenerator.getInstance(algorithm, provider);
        KeyPair pair = generator.generateKeyPair();
        Signature signer = provider == null
            ? Signature.getInstance(algorithm)
            : Signature.getInstance(algorithm, provider);
        byte[] data = "hello".getBytes();

        long start = System.nanoTime();
        signer.initSign(pair.getPrivate());
        signer.update(data);
        byte[] sig = signer.sign();
        long ms = (System.nanoTime() - start) / 1_000_000;

        signer.initVerify(pair.getPublic());
        signer.update(data);
        IO.println((
            "%-18s %-4s public %5d, signature %5d bytes, valid %b, sign %d ms").formatted(
            algorithm, provider == null ? "JDK" : "BC",
            pair.getPublic().getEncoded().length, sig.length, signer.verify(sig), ms));
    }

    static void main() throws Exception {
        for (String a : new String[] {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
            show(a, null);
        }
        Provider bc = new BouncyCastleProvider();
        show("SLH-DSA-SHA2-128S", bc);
        show("SLH-DSA-SHA2-128F", bc);
    }
}
