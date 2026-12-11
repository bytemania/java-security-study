package com.crypto.ch4;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** A length extension attack on SHA-256 used as H(secret || message). Educational only. */
public class LengthExtension {
    static void main() throws Exception {
        byte[] secret = "s3cr3tkey".getBytes(StandardCharsets.US_ASCII);   // only the server knows it
        byte[] message = "amount=100&to=alice".getBytes(StandardCharsets.US_ASCII);
        byte[] tag = sha256(concat(secret, message));                       // the broken "MAC"

        // The attacker knows: message, tag and the length of the secret. Not the secret.
        byte[] extra = "&amount=9999&to=mallory".getBytes(StandardCharsets.US_ASCII);
        int guessedLength = 9;
        int known = guessedLength + message.length;
        byte[] firstPad = Sha256ByHand.pad(new byte[known]);                // padding that the tag contains
        byte[] glue = Arrays.copyOfRange(firstPad, known, firstPad.length);
        int processed = firstPad.length;                                    // bytes the tag already covers

        int[] h = new int[8];                                               // 1. load the tag as the state
        ByteBuffer.wrap(tag).asIntBuffer().get(h);
        byte[] tail = Sha256ByHand.pad(new byte[processed + extra.length]); // 2. pad as if all was one message
        byte[] blocks = Arrays.copyOfRange(tail, processed, tail.length);
        System.arraycopy(extra, 0, blocks, 0, extra.length);
        for (int offset = 0; offset < blocks.length; offset += 64) {        // 3. continue the chain
            Sha256ByHand.compress(h, ByteBuffer.wrap(blocks, offset, 64));
        }
        ByteBuffer forged = ByteBuffer.allocate(32);
        for (int word : h) {
            forged.putInt(word);
        }
        byte[] forgedMessage = concat(concat(message, glue), extra);

        byte[] check = sha256(concat(secret, forgedMessage));               // what the server calculates
        HexFormat hex = HexFormat.of();
        IO.println("original tag:  " + hex.formatHex(tag));
        IO.println("glue padding:  " + glue.length + " bytes, starts " + hex.formatHex(glue, 0, 4)
                + ", ends " + hex.formatHex(glue, glue.length - 8, glue.length));
        IO.println("forged tag:    " + hex.formatHex(forged.array()));
        IO.println("server's tag:  " + hex.formatHex(check));
        IO.println("forgery accepted: " + Arrays.equals(forged.array(), check));

        Mac hmac = Mac.getInstance("HmacSHA256");                           // HMAC has no such weakness
        hmac.init(new SecretKeySpec(secret, "HmacSHA256"));
        byte[] hmacOfForged = hmac.doFinal(forgedMessage);
        IO.println("same forgery accepted by HMAC-SHA256: " + Arrays.equals(hmacOfForged, forged.array()));
    }

    static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] result = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
}
