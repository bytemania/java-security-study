package com.crypto.ch5;

import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** CCM, EAX, OCB and GCM-SIV from Bouncy Castle, all through the same Cipher calls. */
public class OtherModes {
    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        byte[] aad = "header".getBytes(StandardCharsets.US_ASCII);
        byte[] text = "meet at noon".getBytes(StandardCharsets.US_ASCII);

        for (String mode : new String[] {"GCM", "CCM", "EAX", "OCB", "GCM-SIV"}) {
            byte[] sealed = seal(mode, aad, text);
            Cipher d = Cipher.getInstance("AES/" + mode + "/NoPadding", "BC");
            d.init(Cipher.DECRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
            d.updateAAD(aad);
            boolean ok = Arrays.equals(text, d.doFinal(sealed));
            IO.println("%-8s %d bytes -> %d bytes, round trip: %b".formatted(mode, text.length, sealed.length, ok));
        }

        // Nonce reuse: GCM leaks the XOR of the texts, GCM-SIV only whether they are equal
        byte[] a = "transfer 100 EUR".getBytes(StandardCharsets.US_ASCII);
        byte[] b = "transfer 900 EUR".getBytes(StandardCharsets.US_ASCII);
        for (String mode : new String[] {"GCM", "GCM-SIV"}) {
            byte[] ca = seal(mode, aad, a);
            byte[] cb = seal(mode, aad, b);
            byte[] caAgain = seal(mode, aad, a);
            int same = 0;
            for (int i = 0; i < 16; i++) {
                if ((ca[i] ^ cb[i]) == (a[i] ^ b[i])) {
                    same++;
                }
            }
            IO.println(("%-8s same text twice gives the same output: %b; "
                    + "C1 xor C2 = P1 xor P2 in %d of 16 bytes").formatted(mode, Arrays.equals(ca, caAgain), same));
        }
    }

    static byte[] seal(String mode, byte[] aad, byte[] text) throws Exception {
        Cipher c = Cipher.getInstance("AES/" + mode + "/NoPadding", "BC");
        c.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        c.updateAAD(aad);
        return c.doFinal(text);
    }
}
