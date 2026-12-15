package com.crypto.ch5;

import java.nio.charset.StandardCharsets;
import java.security.Security;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** What the providers do when a nonce is reused, and when they release decrypted data. */
public class GcmRules {
    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        byte[] first = "attack at dawn!!".getBytes(StandardCharsets.US_ASCII);
        byte[] second = "retreat at nine!".getBytes(StandardCharsets.US_ASCII);

        // 1. The same Cipher object refuses to encrypt twice with the same key and nonce
        for (String provider : new String[] {"SunJCE", "BC"}) {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding", provider);
            c.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
            c.doFinal(first);
            try {
                c.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
                c.doFinal(second);
                IO.println(provider + ": second encryption allowed");
            } catch (Exception e) {
                IO.println(provider + ": " + e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }

        // 2. Two new Cipher objects cannot know about each other: the key stream repeats
        byte[] c1 = seal(first);
        byte[] c2 = seal(second);
        byte[] xorC = new byte[16];
        byte[] xorP = new byte[16];
        for (int i = 0; i < 16; i++) {
            xorC[i] = (byte) (c1[i] ^ c2[i]);
            xorP[i] = (byte) (first[i] ^ second[i]);
        }
        Demo.print("C1 xor C2", xorC);
        Demo.print("P1 xor P2", xorP);

        // 3. When is decrypted data released? Feed 3 blocks and the tag with update()
        byte[] blocks = "0123456789abcdef".repeat(3).getBytes(StandardCharsets.US_ASCII);
        byte[] sealed = seal(blocks);
        for (String provider : new String[] {"SunJCE", "BC"}) {
            Cipher d = Cipher.getInstance("AES/GCM/NoPadding", provider);
            d.init(Cipher.DECRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
            byte[] early = d.update(sealed);
            byte[] rest = d.doFinal();
            IO.println(provider + ": update() returned " + (early == null ? 0 : early.length)
                    + " bytes, doFinal() returned " + rest.length + " bytes");
        }
    }

    static byte[] seal(byte[] text) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        return c.doFinal(text);
    }
}
