package com.crypto.ch3;

import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;

public class CbcPaddingExample {
    static void main() throws Exception {
        IvParameterSpec iv = new IvParameterSpec(Demo.IV);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding", "BC");

        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, iv);
        byte[] encrypted = cipher.doFinal(Demo.UNALIGNED);

        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, iv);
        // getOutputSize() is an upper bound, not the final length
        byte[] buffer = new byte[cipher.getOutputSize(encrypted.length)];
        int length = cipher.update(encrypted, 0, encrypted.length, buffer, 0);
        length += cipher.doFinal(buffer, length);

        Demo.print("input", Demo.UNALIGNED);
        Demo.print("encrypted", encrypted);
        Demo.print("decrypted", Arrays.copyOf(buffer, length));
    }
}
