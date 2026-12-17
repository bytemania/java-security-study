package com.crypto.ch7;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/** Generates key pairs, exports them as bytes and imports them again. */
public class KeyPairs {
    static KeyPair generate(String algorithm) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
        switch (algorithm) {
            case "RSA" -> generator.initialize(3072);
            case "EC" -> generator.initialize(new ECGenParameterSpec("secp256r1"));
            default -> { } // Ed25519 and ML-DSA-65 have fixed sizes
        }
        return generator.generateKeyPair();
    }

    static void main() throws Exception {
        for (String algorithm : new String[] {"RSA", "EC", "Ed25519", "ML-DSA-65"}) {
            KeyPair pair = generate(algorithm);
            byte[] pub = pair.getPublic().getEncoded();   // SubjectPublicKeyInfo
            byte[] priv = pair.getPrivate().getEncoded(); // PKCS#8 PrivateKeyInfo

            // import: the KeyFactory turns the encodings back into keys
            KeyFactory factory = KeyFactory.getInstance(algorithm);
            PublicKey pub2 = factory.generatePublic(new X509EncodedKeySpec(pub));
            PrivateKey priv2 = factory.generatePrivate(new PKCS8EncodedKeySpec(priv));

            IO.println("%-9s public %s %5d bytes, private %s %5d bytes, same: %b".formatted(algorithm, pair.getPublic().getFormat(), pub.length,
                pair.getPrivate().getFormat(), priv.length,
                pub2.equals(pair.getPublic()) && priv2.equals(pair.getPrivate())));
        }
    }
}
