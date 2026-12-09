package com.crypto.ch3;

import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.util.encoders.Hex;

public class ChaChaExample {
    static void main() throws Exception {
        byte[] keyBytes = Hex.decode("000102030405060708090a0b0c0d0e0f"
                                   + "000102030405060708090a0b0c0d0e0f");
        byte[] input = Demo.UNALIGNED;

        // Bouncy Castle name
        Cipher bc = Cipher.getInstance("ChaCha7539", "BC");
        bc.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "ChaCha7539"),
                new IvParameterSpec(Demo.NONCE));
        byte[] fromBc = bc.doFinal(input);

        // JDK name (Java 11 and later): nonce plus initial block counter
        Cipher jdk = Cipher.getInstance("ChaCha20", "SunJCE");
        jdk.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "ChaCha20"),
                new ChaCha20ParameterSpec(Demo.NONCE, 0));
        byte[] fromJdk = jdk.doFinal(input);

        Demo.print("input", input);
        Demo.print("BC", fromBc);
        Demo.print("SunJCE", fromJdk);
    }
}
