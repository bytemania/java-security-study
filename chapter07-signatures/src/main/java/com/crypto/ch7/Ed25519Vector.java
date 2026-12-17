package com.crypto.ch7;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;

/** Ed25519: the first test vector of RFC 8032, and deterministic signing. */
public class Ed25519Vector {
    static void main() throws Exception {
        HexFormat hex = HexFormat.of();
        byte[] seed = hex.parseHex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        String expected =
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

        // the private key of EdDSA is a 32-byte seed
        KeyFactory factory = KeyFactory.getInstance("Ed25519");
        PrivateKey key = factory.generatePrivate(
            new EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed));

        Signature ed = Signature.getInstance("Ed25519");
        ed.initSign(key);
        ed.update(new byte[0]); // test 1 signs the empty message
        byte[] sig = ed.sign();
        IO.println("signature : " + hex.formatHex(sig, 0, 32));
        IO.println("            " + hex.formatHex(sig, 32, 64));
        IO.println("RFC 8032  : " + hex.formatHex(sig).equals(expected));

        // no random input: the same key and message give the same signature
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[][] two = new byte[2][];
        for (int i = 0; i < 2; i++) {
            ed.initSign(pair.getPrivate());
            ed.update("hello".getBytes());
            two[i] = ed.sign();
        }
        IO.println("same twice: " + Arrays.equals(two[0], two[1]));
    }
}
