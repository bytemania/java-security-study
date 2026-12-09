package com.crypto.ch3;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import org.bouncycastle.util.encoders.Hex;

/** Shows the bytes each padding scheme adds, by decrypting without padding. */
public class PaddingExample {
    static void main() throws Exception {
        byte[] input = Hex.decode("a0a1a2a3a4a5a6a7a8a9aa"); // 11 bytes
        IvParameterSpec iv = new IvParameterSpec(Demo.IV);
        Cipher raw = Cipher.getInstance("AES/CBC/NoPadding", "BC");

        for (String padding : new String[] {"PKCS7Padding", "ISO7816-4Padding",
                "X9.23Padding", "ISO10126-2Padding", "TBCPadding",
                "ZeroBytePadding"}) {
            Cipher cipher = Cipher.getInstance("AES/CBC/" + padding, "BC");
            cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, iv);
            raw.init(Cipher.DECRYPT_MODE, Demo.KEY, iv);
            byte[] padded = raw.doFinal(cipher.doFinal(input));
            IO.println("%-17s %s".formatted(padding.replace("Padding", ""),
                    Hex.toHexString(padded)));
        }
    }
}
