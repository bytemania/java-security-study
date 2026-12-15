package com.crypto.ch6;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.HexFormat;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.bouncycastle.crypto.PBEParametersGenerator;

/** A password is characters, a PBKDF needs bytes: how the conversion changes the key. */
public class PasswordBytes {
    static final HexFormat HEX = HexFormat.of();
    static final byte[] SALT = HEX.parseHex("000102030405060708090a0b0c0d0e0f");

    static String key(char[] password) throws Exception {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return HEX.formatHex(f.generateSecret(new PBEKeySpec(password, SALT, 10_000, 128)).getEncoded());
    }

    static void main() throws Exception {
        char[] word = "p\u00e4ss".toCharArray();                        // "p\u00e4ss", with the single character U+00E4
        IO.println("UTF-8        : " + HEX.formatHex(PBEParametersGenerator.PKCS5PasswordToUTF8Bytes(word)));
        IO.println("8-bit (PKCS5): " + HEX.formatHex(PBEParametersGenerator.PKCS5PasswordToBytes(word)));
        IO.println("PKCS12 (UTF-16 plus end marker): " + HEX.formatHex(PBEParametersGenerator.PKCS12PasswordToBytes(word)));

        // The same word typed two ways: one character, or "a" followed by a combining diaeresis
        String composed = "p\u00e4ss", decomposed = "pa\u0308ss";
        IO.println("characters   : " + composed.length() + " and " + decomposed.length());
        IO.println("same text    : " + composed.equals(decomposed));
        IO.println("key composed : " + key(composed.toCharArray()));
        IO.println("key decompos.: " + key(decomposed.toCharArray()));
        String nfc = Normalizer.normalize(decomposed, Normalizer.Form.NFKC);
        IO.println("after NFKC   : " + key(nfc.toCharArray()).equals(key(composed.toCharArray())));

        // The JDK turns the characters into UTF-8 bytes before PBKDF2: same key as with the bytes by hand
        byte[] utf8 = composed.getBytes(StandardCharsets.UTF_8);
        String byHand = HEX.formatHex(Pbkdf2Demo.byHand(utf8, SALT, 10_000, 16));
        IO.println("JDK uses UTF-8: " + byHand.equals(key(composed.toCharArray())));
    }
}
