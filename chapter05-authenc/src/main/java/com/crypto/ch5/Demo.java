package com.crypto.ch5;

import java.security.Security;
import java.util.HexFormat;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

/** Shared test values. Fixed keys and nonces are for demonstrations only. */
final class Demo {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    static final SecretKeySpec KEY = new SecretKeySpec(
            Hex.decode("000102030405060708090a0b0c0d0e0f"), "AES");
    static final byte[] NONCE = Hex.decode("cafebabefacedbaddecaf888");
    static final HexFormat HEX = HexFormat.of();

    static void print(String label, byte[] data) {
        IO.println("%-12s: %s".formatted(label, Hex.toHexString(data)));
    }
}
