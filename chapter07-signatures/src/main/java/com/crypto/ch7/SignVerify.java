package com.crypto.ch7;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

/** The Signature class: sign with the private key, verify with the public key. */
public class SignVerify {
    static byte[] sign(String algorithm, PrivateKey key, byte[] data)
            throws Exception {
        Signature signer = Signature.getInstance(algorithm);
        signer.initSign(key);
        signer.update(data);
        return signer.sign();
    }

    static boolean verify(String algorithm, PublicKey key, byte[] data, byte[] sig)
            throws Exception {
        Signature verifier = Signature.getInstance(algorithm);
        verifier.initVerify(key);
        verifier.update(data);
        return verifier.verify(sig);
    }

    static void main() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair alice = generator.generateKeyPair();
        KeyPair mallory = generator.generateKeyPair();

        String algorithm = "SHA256withECDSA";
        byte[] order = "Pay Bob 100 EUR".getBytes(StandardCharsets.UTF_8);
        byte[] sig = sign(algorithm, alice.getPrivate(), order);
        IO.println("signature length : " + sig.length + " bytes");

        byte[] changed = "Pay Bob 900 EUR".getBytes(StandardCharsets.UTF_8);
        IO.println("right key, data  : "
            + verify(algorithm, alice.getPublic(), order, sig));
        IO.println("changed data     : "
            + verify(algorithm, alice.getPublic(), changed, sig));
        IO.println("other public key : "
            + verify(algorithm, mallory.getPublic(), order, sig));
        IO.println("signed again     : same bytes = "
            + Arrays.equals(sig, sign(algorithm, alice.getPrivate(), order)));
    }
}
