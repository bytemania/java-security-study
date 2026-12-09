package com.crypto.ch3;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;

/** Flips one ciphertext bit and reports which plaintext bytes change. */
public class ErrorPropagation {
    static void main() throws Exception {
        byte[] plain = new byte[64];
        Demo.print("key", Demo.KEY.getEncoded()); // loads the provider

        for (String mode : new String[] {"ECB", "CBC", "CFB", "CFB8", "OFB", "CTR"}) {
            Cipher cipher = Cipher.getInstance("AES/" + mode + "/NoPadding", "BC");
            IvParameterSpec iv = mode.equals("ECB") ? null
                    : new IvParameterSpec(Demo.IV);
            cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, iv);
            byte[] encrypted = cipher.doFinal(plain);

            encrypted[16] ^= 0x01; // first byte of the second block

            cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, iv);
            byte[] damaged = cipher.doFinal(encrypted);
            StringBuilder map = new StringBuilder();
            for (int i = 0; i < damaged.length; i++) {
                if (i > 0 && i % 16 == 0) map.append(' ');
                int change = (damaged[i] ^ plain[i]) & 0xff;
                // . unchanged, 1 exactly the flipped bit, X garbled
                map.append(change == 0 ? '.' : change == 1 ? '1' : 'X');
            }
            IO.println("%-4s %s".formatted(mode, map));
        }
    }
}
