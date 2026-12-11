package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import org.bouncycastle.crypto.digests.CSHAKEDigest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.digests.TupleHash;
import org.bouncycastle.crypto.macs.KMAC;
import org.bouncycastle.crypto.params.KeyParameter;

/** SHAKE, cSHAKE, KMAC and TupleHash: functions whose output can be any length. */
public class XofExample {
    static void main() throws Exception {
        HexFormat hex = HexFormat.of();
        byte[] message = "abc".getBytes(StandardCharsets.US_ASCII);

        // 1. Any length, and a shorter output is the start of a longer one
        IO.println("SHAKE256, 16 bytes: " + hex.formatHex(shake(message, 16)));
        IO.println("SHAKE256, 40 bytes: " + hex.formatHex(shake(message, 40)));

        // 2. Squeezing in steps: 16 bytes, then 24 more, gives the same 40 bytes
        SHAKEDigest stream = new SHAKEDigest(256);
        stream.update(message, 0, message.length);
        byte[] steps = new byte[40];
        stream.doOutput(steps, 0, 16);
        stream.doOutput(steps, 16, 24);
        IO.println("16 + 24 bytes equal 40 bytes: " + Arrays.equals(steps, shake(message, 40)));

        // 3. The JDK has SHAKE only as a digest of fixed size (64 bytes for SHAKE256)
        byte[] jdk = MessageDigest.getInstance("SHAKE256").digest(message);
        IO.println("JDK SHAKE256: " + jdk.length + " bytes, same start: "
                + Arrays.equals(Arrays.copyOf(jdk, 40), shake(message, 40)));

        // 4. cSHAKE: a customization string gives unrelated output for the same input
        CSHAKEDigest cshake = new CSHAKEDigest(256, new byte[0], "my protocol, key 1".getBytes(StandardCharsets.US_ASCII));
        cshake.update(message, 0, message.length);
        byte[] custom = new byte[16];
        cshake.doFinal(custom, 0, custom.length);
        IO.println("cSHAKE256         : " + hex.formatHex(custom));

        // 5. KMAC128, sample 1 of the NIST examples for SP 800-185
        KMAC kmac = new KMAC(128, new byte[0]);
        kmac.init(new KeyParameter(hex.parseHex(
                "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")));
        byte[] data = hex.parseHex("00010203");
        kmac.update(data, 0, data.length);
        byte[] tag = new byte[32];
        kmac.doFinal(tag, 0, tag.length);
        IO.println("KMAC128           : " + hex.formatHex(tag));

        // 6. TupleHash: every update is one item, so "ab","c" and "a","bc" differ
        IO.println("TupleHash ab|c    : " + hex.formatHex(tuple("ab", "c")));
        IO.println("TupleHash a|bc    : " + hex.formatHex(tuple("a", "bc")));
    }

    static byte[] shake(byte[] message, int outputLength) {
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(message, 0, message.length);
        byte[] out = new byte[outputLength];
        shake.doFinal(out, 0, outputLength);
        return out;
    }

    static byte[] tuple(String... items) {
        TupleHash tupleHash = new TupleHash(128, new byte[0], 128);    // 128 bits of output
        for (String item : items) {
            byte[] bytes = item.getBytes(StandardCharsets.UTF_8);
            tupleHash.update(bytes, 0, bytes.length);                   // one call = one item
        }
        byte[] out = new byte[16];
        tupleHash.doFinal(out, 0);
        return out;
    }
}
