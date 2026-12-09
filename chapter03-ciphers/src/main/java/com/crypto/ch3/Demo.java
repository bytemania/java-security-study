package com.crypto.ch3;

import java.security.Security;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

/** Shared test values. Fixed keys and IVs are for demonstrations only. */
final class Demo {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    static final SecretKeySpec KEY = new SecretKeySpec(
            Hex.decode("000102030405060708090a0b0c0d0e0f"), "AES");
    static final byte[] IV = Hex.decode("9f741fdb5d8845bdb48a94394e84f8a3");
    static final byte[] NONCE = Hex.decode("010203040506070809101112");

    /** Two identical 16-byte blocks. */
    static final byte[] TWO_BLOCKS = Hex.decode(
            "a0a1a2a3a4a5a6a7a0a1a2a3a4a5a6a7"
          + "a0a1a2a3a4a5a6a7a0a1a2a3a4a5a6a7");
    /** One block and nine bytes: not block aligned. */
    static final byte[] UNALIGNED = Hex.decode(
            "a0a1a2a3a4a5a6a7a0a1a2a3a4a5a6a7"
          + "a0a1a2a3a4a5a6a7a0");

    static void print(String label, byte[] data) {
        IO.println("%-10s: %s".formatted(label, Hex.toHexString(data)));
    }

    static void main() {
        print("Key", KEY.getEncoded());
        print("IV", IV);
        print("Nonce", NONCE);
        print("Two blocks", TWO_BLOCKS);
        print("Unaligned", UNALIGNED);
    }
}
