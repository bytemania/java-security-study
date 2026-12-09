package com.crypto.ch3;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;

public class CtsExample {
    static void main() throws Exception {
        IvParameterSpec iv = new IvParameterSpec(Demo.IV);
        Cipher cipher = Cipher.getInstance("AES/CBC/CTSPadding", "BC");

        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, iv);
        byte[] encrypted = cipher.doFinal(Demo.UNALIGNED);

        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, iv);
        Demo.print("input", Demo.UNALIGNED);
        Demo.print("encrypted", encrypted);
        Demo.print("decrypted", cipher.doFinal(encrypted));
    }
}
