package com.crypto.ch5;

import java.nio.charset.StandardCharsets;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

/** An attacker who knows the layout changes "100" into "900" without the key. */
public class Malleable {
    static void main() throws Exception {
        byte[] order = "pay 100 EUR to alice".getBytes(StandardCharsets.US_ASCII);

        // CTR mode: encryption only
        Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
        ctr.init(Cipher.ENCRYPT_MODE, Demo.KEY, new IvParameterSpec(new byte[16]));
        byte[] sent = ctr.doFinal(order);
        sent[4] ^= '1' ^ '9';                         // the attacker flips bits in byte 4
        ctr.init(Cipher.DECRYPT_MODE, Demo.KEY, new IvParameterSpec(new byte[16]));
        IO.println("CTR decrypts to: " + new String(ctr.doFinal(sent), StandardCharsets.US_ASCII));

        // GCM: encryption and authentication
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        byte[] sealed = gcm.doFinal(order);
        sealed[4] ^= '1' ^ '9';                       // the same change
        gcm.init(Cipher.DECRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        try {
            gcm.doFinal(sealed);
        } catch (AEADBadTagException e) {
            IO.println("GCM refuses it : " + e.getMessage());
        }
    }
}
