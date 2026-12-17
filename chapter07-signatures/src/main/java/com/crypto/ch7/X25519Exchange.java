package com.crypto.ch7;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.InvalidKeyException;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;
import javax.crypto.KDF;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;

/** X25519 key agreement, then HKDF to turn the shared secret into an AES key. */
public class X25519Exchange {
    static void main() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("X25519");
        KeyPair alice = gen.generateKeyPair();
        KeyPair bob = gen.generateKeyPair();

        byte[] aliceZ = agree(alice.getPrivate(), bob.getPublic());
        byte[] bobZ = agree(bob.getPrivate(), alice.getPublic());

        // context: the purpose and both public keys, in a fixed order
        ByteArrayOutputStream info = new ByteArrayOutputStream();
        info.writeBytes("ch7 demo: AES-256 key".getBytes(StandardCharsets.UTF_8));
        info.writeBytes(alice.getPublic().getEncoded());
        info.writeBytes(bob.getPublic().getEncoded());

        SecretKey aliceKey = derive(aliceZ, info.toByteArray());
        SecretKey bobKey = derive(bobZ, info.toByteArray());

        IO.println("public key (X.509)  : "
                + alice.getPublic().getEncoded().length + " bytes");
        IO.println("shared secret       : " + aliceZ.length + " bytes");
        IO.println("secrets equal       : " + Arrays.equals(aliceZ, bobZ));
        IO.println("AES key             : " + aliceKey.getAlgorithm() + ", "
                + aliceKey.getEncoded().length * 8 + " bits");
        IO.println("keys equal          : "
                + Arrays.equals(aliceKey.getEncoded(), bobKey.getEncoded()));

        // a public key of small order would give an all-zero secret
        PublicKey bad = KeyFactory.getInstance("X25519").generatePublic(
                new XECPublicKeySpec(NamedParameterSpec.X25519, BigInteger.ZERO));
        try {
            agree(alice.getPrivate(), bad);
            IO.println("small-order key     : accepted");
        } catch (InvalidKeyException e) {
            IO.println("small-order key     : rejected ("
                    + e.getMessage() + ")");
        }
    }

    static byte[] agree(PrivateKey mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    static SecretKey derive(byte[] z, byte[] info) throws Exception {
        KDF hkdf = KDF.getInstance("HKDF-SHA256");
        return hkdf.deriveKey("AES",
                HKDFParameterSpec.ofExtract().addIKM(z).thenExpand(info, 32));
    }
}
