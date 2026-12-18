package com.crypto.ch8;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import org.bouncycastle.jcajce.spec.DHUParameterSpec;
import org.bouncycastle.jcajce.spec.MQVParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** C(2e, 2s) key agreement: the Unified Model by hand and with BC, and MQV. */
class UnifiedModel {
    static final Provider BC = new BouncyCastleProvider();
    static final byte[] UKM = "Alice|Bob|AES-256".getBytes(StandardCharsets.UTF_8);

    static KeyPair p256() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }

    static byte[] ecdh(PrivateKey mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    static void main() throws Exception {
        KeyPair aliceS = p256(), bobS = p256();          // static, in certificates
        KeyPair aliceE = p256(), bobE = p256();          // ephemeral, one exchange

        // Bouncy Castle: static keys in init/doPhase, ephemeral keys as parameters
        KeyAgreement alice = KeyAgreement.getInstance("ECCDHUwithSHA256CKDF", BC);
        alice.init(aliceS.getPrivate(), new DHUParameterSpec(aliceE, bobE.getPublic(),
            UKM));
        alice.doPhase(bobS.getPublic(), true);
        SecretKey aliceKey = alice.generateSecret("AES[256]");
        KeyAgreement bob = KeyAgreement.getInstance("ECCDHUwithSHA256CKDF", BC);
        bob.init(bobS.getPrivate(), new DHUParameterSpec(bobE, aliceE.getPublic(),
            UKM));
        bob.doPhase(aliceS.getPublic(), true);
        SecretKey bobKey = bob.generateSecret("AES[256]");
        IO.println("Unified, BC agree : " + aliceKey.equals(bobKey));

        // by hand with the JDK: Z = Ze || Zs, then the one-step KDF of SP 800-56C
        byte[] ze = ecdh(aliceE.getPrivate(), bobE.getPublic());
        byte[] zs = ecdh(aliceS.getPrivate(), bobS.getPublic());
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(new byte[] {0, 0, 0, 1});
        sha.update(ze);
        sha.update(zs);
        sha.update(UKM);
        IO.println("by hand = BC      : "
            + Arrays.equals(sha.digest(), aliceKey.getEncoded()));

        // MQV: the same keys, combined through the implicit signatures
        KeyAgreement aliceMqv = KeyAgreement.getInstance("ECMQVwithSHA256CKDF", BC);
        aliceMqv.init(aliceS.getPrivate(), new MQVParameterSpec(aliceE,
            bobE.getPublic(), UKM));
        aliceMqv.doPhase(bobS.getPublic(), true);
        KeyAgreement bobMqv = KeyAgreement.getInstance("ECMQVwithSHA256CKDF", BC);
        bobMqv.init(bobS.getPrivate(), new MQVParameterSpec(bobE,
            aliceE.getPublic(), UKM));
        bobMqv.doPhase(aliceS.getPublic(), true);
        SecretKey mqv = aliceMqv.generateSecret("AES[256]");
        IO.println("MQV, both agree   : "
            + mqv.equals(bobMqv.generateSecret("AES[256]")));
        IO.println("MQV = Unified key : " + mqv.equals(aliceKey));

        // a stolen static key is not enough without the ephemeral private key
        KeyPair mallory = p256();
        KeyAgreement fake = KeyAgreement.getInstance("ECCDHUwithSHA256CKDF", BC);
        fake.init(aliceS.getPrivate(), new DHUParameterSpec(mallory,
            bobE.getPublic(), UKM));
        fake.doPhase(bobS.getPublic(), true);
        IO.println("stolen static key : "
            + fake.generateSecret("AES[256]").equals(bobKey));
    }
}
