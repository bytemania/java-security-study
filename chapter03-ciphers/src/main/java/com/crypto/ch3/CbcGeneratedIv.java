package com.crypto.ch3;

import java.security.AlgorithmParameters;
import javax.crypto.Cipher;

public class CbcGeneratedIv {
    static void main() throws Exception {
        byte[] input = Demo.TWO_BLOCKS; // also loads the provider
        Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding", "BC");

        for (int run = 1; run <= 2; run++) {
            cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY); // IV chosen for us
            byte[] iv = cipher.getIV();
            AlgorithmParameters params = cipher.getParameters();
            byte[] encrypted = cipher.doFinal(input);

            IO.println("Run " + run);
            Demo.print("iv", iv);
            Demo.print("encrypted", encrypted);

            cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, params);
            Demo.print("decrypted", cipher.doFinal(encrypted));
        }
    }
}
