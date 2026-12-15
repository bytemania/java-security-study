package com.crypto.ch5;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.SecureRandom;
import java.security.Security;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** ChaCha20-Poly1305 in the JDK, and XChaCha20-Poly1305 with a random 24-byte nonce in Bouncy Castle. */
public class ChaChaPolyExample {
    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        SecretKey key = KeyGenerator.getInstance("ChaCha20").generateKey();     // 256 bits
        byte[] aad = "header".getBytes(StandardCharsets.US_ASCII);
        byte[] text = "meet at noon".getBytes(StandardCharsets.US_ASCII);

        Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(Demo.NONCE)); // 12 bytes
        cipher.updateAAD(aad);
        byte[] sealed = cipher.doFinal(text);
        IO.println("ChaCha20-Poly1305: " + text.length + " bytes -> " + sealed.length + " bytes");

        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(Demo.NONCE));
        cipher.updateAAD(aad);
        IO.println("decrypted: " + new String(cipher.doFinal(sealed), StandardCharsets.US_ASCII));

        try {                                                                   // the JDK remembers the last pair
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(Demo.NONCE));
            IO.println("same key and nonce again: allowed");
        } catch (InvalidKeyException e) {
            IO.println("same key and nonce again: " + e.getMessage());
        }

        byte[] nonce24 = new byte[24];                                          // random nonce is safe here
        new SecureRandom().nextBytes(nonce24);
        Cipher x = Cipher.getInstance("XChaCha20-Poly1305", "BC");
        x.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(nonce24));
        x.updateAAD(aad);
        IO.println("XChaCha20-Poly1305 with a 24-byte nonce: " + x.doFinal(text).length + " bytes");
    }
}
