package com.crypto.ch3;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import java.nio.charset.StandardCharsets;

/** WRONG on purpose: two messages under the same key and nonce. */
public class NonceReuse {
    static void main() throws Exception {
        byte[] first = "PAY ALICE 100 EUR".getBytes(StandardCharsets.US_ASCII);
        byte[] second = "PAY MALLORY 9 EUR".getBytes(StandardCharsets.US_ASCII);
        IvParameterSpec nonce = new IvParameterSpec(Demo.NONCE); // loads BC

        byte[] c1 = encrypt(first, nonce);
        byte[] c2 = encrypt(second, nonce);

        // The attacker has c1, c2 and knows (or guesses) the first message
        byte[] recovered = new byte[c2.length];
        for (int i = 0; i < c2.length; i++) {
            recovered[i] = (byte) (c1[i] ^ c2[i] ^ first[i]);
        }
        IO.println("Recovered: "
                + new String(recovered, StandardCharsets.US_ASCII));
    }

    private static byte[] encrypt(byte[] data, IvParameterSpec nonce)
            throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, nonce);
        return cipher.doFinal(data);
    }
}
