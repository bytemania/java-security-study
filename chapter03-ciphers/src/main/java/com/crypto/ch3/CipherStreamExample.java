package com.crypto.ch3;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.AlgorithmParameters;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import org.bouncycastle.jcajce.io.CipherInputStream;
import org.bouncycastle.jcajce.io.CipherOutputStream;

public class CipherStreamExample {
    static void main() throws Exception {
        byte[] input = Demo.UNALIGNED; // also loads the provider
        SecretKey key = KeyGenerator.getInstance("AES", "BC").generateKey();
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding", "BC");

        cipher.init(Cipher.ENCRYPT_MODE, key);
        AlgorithmParameters params = cipher.getParameters();
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (OutputStream out = new CipherOutputStream(bytes, cipher)) {
            out.write(input);
        } // close() calls doFinal() and writes the padding
        byte[] encrypted = bytes.toByteArray();

        cipher.init(Cipher.DECRYPT_MODE, key, params);
        byte[] decrypted;
        try (InputStream in = new CipherInputStream(
                new ByteArrayInputStream(encrypted), cipher)) {
            decrypted = in.readAllBytes(); // read to the end of the stream
        }

        IO.println("input length    : " + input.length);
        IO.println("encrypted length: " + encrypted.length);
        Demo.print("decrypted", decrypted);
    }
}
