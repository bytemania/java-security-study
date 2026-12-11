package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Security;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** HMAC and AES-CMAC through the Mac class, and how to check a tag. */
public class MacExample {
    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        byte[] data = "Hello World!".getBytes(StandardCharsets.UTF_8);
        HexFormat hex = HexFormat.of();

        SecretKey hmacKey = new SecretKeySpec(hex.parseHex(
                "2ccd85dfc8d18cb5d84fef4b198554699fece6e8692c9147b0da983f5b7bd413"), "HmacSHA256");
        SecretKey cmacKey = new SecretKeySpec(hex.parseHex("dfa66747de9ae63030ca32611497c827"), "AES");

        byte[] hmac = computeMac("HmacSHA256", hmacKey, data);
        byte[] cmac = computeMac("AESCMAC", cmacKey, data);
        IO.println("HMAC-SHA256: " + hex.formatHex(hmac));
        IO.println("AES-CMAC   : " + hex.formatHex(cmac));

        // The receiver computes the tag again and compares in constant time
        IO.println("genuine message ok : "
                + MessageDigest.isEqual(hmac, computeMac("HmacSHA256", hmacKey, data)));
        byte[] tampered = "Hello World?".getBytes(StandardCharsets.UTF_8);
        IO.println("tampered message ok: "
                + MessageDigest.isEqual(hmac, computeMac("HmacSHA256", hmacKey, tampered)));
        IO.println("wrong key ok       : "
                + MessageDigest.isEqual(hmac, computeMac("HmacSHA256",
                        new SecretKeySpec(new byte[32], "HmacSHA256"), data)));
    }

    /** Return a MAC computed over data with the named algorithm and key. */
    static byte[] computeMac(String algorithm, SecretKey key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance(algorithm, "BC");
        mac.init(key);
        mac.update(data);
        return mac.doFinal();
    }
}
