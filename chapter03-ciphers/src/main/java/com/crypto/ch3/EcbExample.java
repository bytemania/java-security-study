package com.crypto.ch3;

import javax.crypto.Cipher;

public class EcbExample {
    static void main() throws Exception {
        byte[] input = Demo.TWO_BLOCKS; // also loads the provider
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding", "BC");

        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY);
        byte[] encrypted = cipher.doFinal(input);

        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY);
        byte[] decrypted = cipher.doFinal(encrypted);

        Demo.print("input", input);
        Demo.print("encrypted", encrypted);
        Demo.print("decrypted", decrypted);
    }
}
