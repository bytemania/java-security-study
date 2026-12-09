package com.crypto.ch3;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;

public class CbcExample {
    static void main() throws Exception {
        IvParameterSpec iv = new IvParameterSpec(Demo.IV);
        Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding", "BC");

        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, iv);
        byte[] encrypted = cipher.doFinal(Demo.TWO_BLOCKS);

        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, iv);
        byte[] decrypted = cipher.doFinal(encrypted);

        Demo.print("input", Demo.TWO_BLOCKS);
        Demo.print("encrypted", encrypted);
        Demo.print("decrypted", decrypted);
    }
}
