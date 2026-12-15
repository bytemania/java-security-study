package com.crypto.ch5;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/** AES-GCM with associated data: encrypt, decrypt, and two kinds of tampering. */
public class GcmBasics {
    static void main() throws Exception {
        byte[] header = "to: bob, msg-id: 42".getBytes(StandardCharsets.US_ASCII);   // sent in clear
        byte[] body = "meet at noon".getBytes(StandardCharsets.US_ASCII);           // kept secret

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        cipher.updateAAD(header);                        // AAD first, then the data
        byte[] sealed = cipher.doFinal(body);
        IO.println("plaintext " + body.length + " bytes -> output " + sealed.length
                + " bytes (" + body.length + " ciphertext + 16 tag)");
        Demo.print("ciphertext", Arrays.copyOf(sealed, body.length));
        Demo.print("tag", Arrays.copyOfRange(sealed, body.length, sealed.length));

        IO.println("decrypted      : " + new String(open(header, sealed), StandardCharsets.US_ASCII));

        byte[] badBody = sealed.clone();
        badBody[0] ^= 1;
        IO.println("ciphertext changed: " + attempt(header, badBody));

        byte[] badHeader = "to: eve, msg-id: 42".getBytes(StandardCharsets.US_ASCII);
        IO.println("header changed    : " + attempt(badHeader, sealed));
    }

    static byte[] open(byte[] header, byte[] sealed) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        cipher.updateAAD(header);
        return cipher.doFinal(sealed);
    }

    static String attempt(byte[] header, byte[] sealed) throws Exception {
        try {
            open(header, sealed);
            return "accepted";
        } catch (AEADBadTagException e) {
            return "rejected (" + e.getMessage() + ")";
        }
    }
}
