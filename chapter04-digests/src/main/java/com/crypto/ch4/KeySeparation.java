package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;

/** One secret, two unrelated keys: the context string decides which key you get. */
public class KeySeparation {
    static void main() throws Exception {
        byte[] secret = HexFormat.of().parseHex(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        KDF hkdf = KDF.getInstance("HKDF-SHA256");

        byte[] encryptionKey = derive(hkdf, secret, "example app v1 encryption");
        byte[] macKey = derive(hkdf, secret, "example app v1 authentication");

        IO.println("encryption key: " + HexFormat.of().formatHex(encryptionKey));
        IO.println("MAC key       : " + HexFormat.of().formatHex(macKey));
    }

    static byte[] derive(KDF hkdf, byte[] secret, String context) throws Exception {
        return hkdf.deriveData(HKDFParameterSpec.ofExtract()
                .addIKM(secret)
                .thenExpand(context.getBytes(StandardCharsets.UTF_8), 32));
    }
}
