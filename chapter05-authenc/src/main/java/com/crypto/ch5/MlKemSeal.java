package com.crypto.ch5;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Encrypts a message to an ML-KEM public key: KEM, then HKDF, then AES-GCM. */
class MlKemSeal {
    static final byte[] INFO = utf8("ch5 ML-KEM-768 HKDF-SHA256 AES-256-GCM v1");
    // Every message gets a fresh key from the KEM, so a fixed nonce is safe
    static final byte[] NONCE = new byte[12];

    record Sealed(byte[] encapsulation, byte[] ciphertext) {}

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair bob = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        byte[] aad = utf8("to=bob");

        Sealed sealed = seal(bob.getPublic(), utf8("Meet at noon"), aad, "SunJCE");
        IO.println("encapsulation %d bytes, ciphertext %d bytes".formatted(
                sealed.encapsulation().length, sealed.ciphertext().length));
        IO.println("opened: " + text(open(bob.getPrivate(), sealed, aad)));

        // Bouncy Castle encapsulates to the JDK key; the JDK decapsulates
        Sealed fromBc = seal(bob.getPublic(), utf8("Hello from BC"), aad, "BC");
        IO.println("opened: " + text(open(bob.getPrivate(), fromBc, aad)));

        // A changed encapsulation is not rejected by ML-KEM: it gives another secret
        byte[] bad = sealed.encapsulation().clone();
        bad[0] ^= 1;
        tryOpen("changed encapsulation", bob.getPrivate(),
                new Sealed(bad, sealed.ciphertext()), aad);
        KeyPair eve = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        tryOpen("wrong private key", eve.getPrivate(), sealed, aad);
    }

    static Sealed seal(PublicKey recipient, byte[] plaintext, byte[] aad,
            String provider) throws GeneralSecurityException {
        KEM.Encapsulated enc = KEM.getInstance("ML-KEM", provider)
                .newEncapsulator(recipient).encapsulate();
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, deriveKey(enc.key()),
                new GCMParameterSpec(128, NONCE));
        gcm.updateAAD(aad);
        return new Sealed(enc.encapsulation(), gcm.doFinal(plaintext));
    }

    static byte[] open(PrivateKey key, Sealed sealed, byte[] aad)
            throws GeneralSecurityException {
        SecretKey shared = KEM.getInstance("ML-KEM").newDecapsulator(key)
                .decapsulate(sealed.encapsulation());
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.DECRYPT_MODE, deriveKey(shared),
                new GCMParameterSpec(128, NONCE));
        gcm.updateAAD(aad);
        return gcm.doFinal(sealed.ciphertext());
    }

    /** HKDF-SHA256 turns the 32-byte KEM secret into an AES-256 key for this use. */
    static SecretKey deriveKey(SecretKey shared) throws GeneralSecurityException {
        KDF hkdf = KDF.getInstance("HKDF-SHA256");
        return hkdf.deriveKey("AES",
                HKDFParameterSpec.ofExtract().addIKM(shared).thenExpand(INFO, 32));
    }

    static void tryOpen(String label, PrivateKey key, Sealed sealed, byte[] aad) {
        try {
            open(key, sealed, aad);
            IO.println(label + ": opened");
        } catch (GeneralSecurityException e) {
            IO.println(label + ": " + e.getClass().getSimpleName());
        }
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static String text(byte[] b) {
        return new String(b, StandardCharsets.UTF_8);
    }
}
