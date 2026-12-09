package com.crypto.ch3;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/** Does each CipherInputStream report a modified GCM message? */
public class TamperedStream {
    static void main() throws Exception {
        GCMParameterSpec spec = new GCMParameterSpec(128, Demo.NONCE);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, spec);
        byte[] encrypted = cipher.doFinal(Demo.UNALIGNED);
        encrypted[0] ^= 1; // tamper

        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, spec);
        read("javax.crypto", new javax.crypto.CipherInputStream(
                new ByteArrayInputStream(encrypted), cipher));

        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, spec);
        read("bouncycastle", new org.bouncycastle.jcajce.io.CipherInputStream(
                new ByteArrayInputStream(encrypted), cipher));
    }

    private static void read(String label, InputStream in) {
        try (in) {
            IO.println(label + ": accepted " + in.readAllBytes().length
                    + " bytes");
        } catch (IOException e) {
            IO.println(label + ": " + e.getClass().getSimpleName());
        }
    }
}
