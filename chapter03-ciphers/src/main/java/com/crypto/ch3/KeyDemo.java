package com.crypto.ch3;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.util.encoders.Hex;

public class KeyDemo {
    static void main() throws Exception {
        // 1. Wrap bytes that already exist
        byte[] keyBytes = Hex.decode("000102030405060708090a0b0c0d0e0f");
        SecretKey imported = new SecretKeySpec(keyBytes, "AES");

        // 2. Generate a new random key
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey generated = generator.generateKey();

        for (SecretKey key : new SecretKey[] {imported, generated}) {
            IO.println(key.getAlgorithm() + " "
                    + key.getEncoded().length * 8 + " bits");
        }
    }
}
