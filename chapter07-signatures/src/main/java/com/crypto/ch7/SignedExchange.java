package com.crypto.ch7;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import javax.crypto.KeyAgreement;

/** Mallory in the middle of an X25519 exchange, and a signature that stops him. */
public class SignedExchange {
    static void main() throws Exception {
        KeyPairGenerator xdh = KeyPairGenerator.getInstance("X25519");
        KeyPair alice = xdh.generateKeyPair();
        KeyPair bob = xdh.generateKeyPair();
        KeyPair mallory = xdh.generateKeyPair();

        // Mallory replaces each public key in transit with his own
        byte[] aliceZ = agree(alice.getPrivate(), mallory.getPublic());
        byte[] bobZ = agree(bob.getPrivate(), mallory.getPublic());
        byte[] malloryWithAlice = agree(mallory.getPrivate(), alice.getPublic());
        byte[] malloryWithBob = agree(mallory.getPrivate(), bob.getPublic());

        IO.println("without signatures");
        IO.println("  Alice == Bob      : " + Arrays.equals(aliceZ, bobZ));
        IO.println("  Mallory has Alice : "
                + Arrays.equals(aliceZ, malloryWithAlice));
        IO.println("  Mallory has Bob   : "
                + Arrays.equals(bobZ, malloryWithBob));

        // Alice has a long-term Ed25519 key; Bob already trusts its public key
        KeyPair aliceId = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] aliceShare = alice.getPublic().getEncoded();
        byte[] aliceSig = sign(aliceId.getPrivate(), aliceShare);

        // Mallory can swap the share, but cannot sign his own with Alice's key
        byte[] swapped = mallory.getPublic().getEncoded();

        IO.println("with Alice's signature on her share");
        IO.println("  Bob accepts real  : "
                + verify(aliceId.getPublic(), aliceShare, aliceSig));
        IO.println("  Bob accepts swap  : "
                + verify(aliceId.getPublic(), swapped, aliceSig));
    }

    static byte[] agree(PrivateKey mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    static byte[] sign(PrivateKey key, byte[] data) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    static boolean verify(PublicKey key, byte[] data, byte[] sig) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initVerify(key);
        s.update(data);
        return s.verify(sig);
    }
}
