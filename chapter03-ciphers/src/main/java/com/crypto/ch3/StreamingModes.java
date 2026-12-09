package com.crypto.ch3;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;

public class StreamingModes {
    static void main() throws Exception {
        Demo.print("input", Demo.UNALIGNED);
        run("CTR", Demo.NONCE); // 12-byte nonce, BC counts in the other 4
        run("CFB", Demo.IV);
        run("CFB8", Demo.IV);
        run("OFB", Demo.IV);
    }

    private static void run(String mode, byte[] ivBytes) throws Exception {
        IvParameterSpec iv = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/" + mode + "/NoPadding", "BC");

        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, iv);
        byte[] encrypted = cipher.doFinal(Demo.UNALIGNED);
        Demo.print(mode, encrypted);

        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, iv);
        if (!java.util.Arrays.equals(Demo.UNALIGNED, cipher.doFinal(encrypted))) {
            throw new IllegalStateException(mode + " round trip failed");
        }
    }
}
