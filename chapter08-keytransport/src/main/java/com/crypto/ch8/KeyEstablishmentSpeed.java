package com.crypto.ch8;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Rough cost of one key establishment, sender and recipient, with the JDK. */
class KeyEstablishmentSpeed {
    interface Op { void run() throws Exception; }

    static double micros(Op op) throws Exception {
        for (int i = 0; i < 300; i++) op.run();                 // warm up
        int n = 0;
        long start = System.nanoTime(), end = start + 1_000_000_000L;
        while (System.nanoTime() < end) { op.run(); n++; }
        return (System.nanoTime() - start) / 1000.0 / n;
    }

    static KeyPair pair(String alg, AlgorithmParameterSpec spec) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(alg);
        gen.initialize(spec);
        return gen.generateKeyPair();
    }

    static void print(String name, double send, double receive) {
        IO.println("%-20s sender %8.1f us, recipient %8.1f us".formatted(
            name, send, receive));
    }

    static void main() throws Exception {
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        SecretKey cek = aes.generateKey();

        // RSA-OAEP: wrap with the public key, unwrap with the private key
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(3072);
        KeyPair rsa = rsaGen.generateKeyPair();
        Cipher wrap = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        wrap.init(Cipher.WRAP_MODE, rsa.getPublic());
        Cipher unwrap = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        unwrap.init(Cipher.UNWRAP_MODE, rsa.getPrivate());
        byte[] wrapped = wrap.wrap(cek);
        print("RSA-3072 OAEP", micros(() -> wrap.wrap(cek)),
            micros(() -> unwrap.unwrap(wrapped, "AES", Cipher.SECRET_KEY)));

        // ephemeral-static ECDH and X25519: the sender makes a key pair each time
        for (String[] c : new String[][] {{"EC", "secp256r1", "ECDH", "ECDH P-256"},
                {"X25519", "X25519", "X25519", "X25519"}}) {
            AlgorithmParameterSpec spec = c[0].equals("EC")
                ? new ECGenParameterSpec(c[1]) : new NamedParameterSpec(c[1]);
            KeyPair recipient = pair(c[0], spec);
            KeyPair sender = pair(c[0], spec);
            KeyAgreement ka = KeyAgreement.getInstance(c[2]);
            print(c[3], micros(() -> {
                ka.init(pair(c[0], spec).getPrivate());
                ka.doPhase(recipient.getPublic(), true);
                ka.generateSecret();
            }), micros(() -> {
                ka.init(recipient.getPrivate());
                ka.doPhase(sender.getPublic(), true);
                ka.generateSecret();
            }));
        }

        // ML-KEM-768: encapsulate and decapsulate
        KeyPair mlkem = pair("ML-KEM", new NamedParameterSpec("ML-KEM-768"));
        KEM.Encapsulator enc = KEM.getInstance("ML-KEM").newEncapsulator(
            mlkem.getPublic());
        KEM.Decapsulator dec = KEM.getInstance("ML-KEM").newDecapsulator(
            mlkem.getPrivate());
        byte[] c = enc.encapsulate().encapsulation();
        print("ML-KEM-768", micros(enc::encapsulate),
            micros(() -> dec.decapsulate(c)));
        IO.println("%-20s %8.1f us".formatted("ML-KEM-768 key pair",
            micros(() -> pair("ML-KEM", new NamedParameterSpec("ML-KEM-768")))));
    }
}
