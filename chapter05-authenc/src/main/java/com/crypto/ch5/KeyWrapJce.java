package com.crypto.ch5;

import java.security.Key;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** Wrapping keys with the Cipher class: AES-KW, AES-KWP and the names the JDK gives them. */
public class KeyWrapJce {
    static void main() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey kek = generator.generateKey();                 // key-encryption key
        SecretKey dataKey = generator.generateKey();             // the key to protect

        Cipher wrapper = Cipher.getInstance("AES/KW/NoPadding");
        wrapper.init(Cipher.WRAP_MODE, kek);
        byte[] wrapped = wrapper.wrap(dataKey);
        IO.println("AES-KW : 32-byte key -> " + wrapped.length + " bytes");

        wrapper.init(Cipher.UNWRAP_MODE, kek);
        Key back = wrapper.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
        IO.println("unwrapped equals the original: " + Arrays.equals(back.getEncoded(), dataKey.getEncoded()));

        Cipher oldName = Cipher.getInstance("AESWrap");
        oldName.init(Cipher.WRAP_MODE, kek);
        IO.println("AESWrap gives the same bytes: " + Arrays.equals(wrapped, oldName.wrap(dataKey)));

        // AES-KWP wraps keys of any length: test vector of RFC 5649, a 20-byte key
        SecretKeySpec kek192 = new SecretKeySpec(
                Demo.HEX.parseHex("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8"), "AES");
        SecretKeySpec hmacKey = new SecretKeySpec(
                Demo.HEX.parseHex("c37b7e6492584340bed12207808941155068f738"), "HmacSHA1");
        Cipher kwp = Cipher.getInstance("AES/KWP/NoPadding");
        kwp.init(Cipher.WRAP_MODE, kek192);
        Demo.print("AES-KWP", kwp.wrap(hmacKey));

        try {
            wrapper.init(Cipher.WRAP_MODE, kek);
            wrapper.wrap(hmacKey);                                // 20 bytes is not a multiple of 8
        } catch (Exception e) {
            IO.println("AES-KW with 20 bytes: " + e.getClass().getSimpleName());
        }
    }
}
