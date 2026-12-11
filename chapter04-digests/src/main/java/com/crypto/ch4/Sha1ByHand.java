package com.crypto.ch4;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

/** SHA-1 written out step by step (educational only, SHA-1 is broken), checked against the JDK. */
public class Sha1ByHand {
    static void main() throws Exception {
        for (String text : new String[] {"abc", "a".repeat(55), "a".repeat(56)}) {
            byte[] message = text.getBytes(StandardCharsets.US_ASCII);
            byte[] jdk = MessageDigest.getInstance("SHA-1").digest(message);
            IO.println("%2d bytes: %s, same as JDK: %b".formatted(message.length,
                    HexFormat.of().formatHex(digest(message)).substring(0, 16) + "...",
                    Arrays.equals(digest(message), jdk)));
        }
    }

    static byte[] digest(byte[] message) {
        int[] h = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
        int length = ((message.length + 8) / 64 + 1) * 64;
        byte[] padded = Arrays.copyOf(message, length);
        padded[message.length] = (byte) 0x80;
        ByteBuffer.wrap(padded).putLong(length - 8, message.length * 8L);
        for (int offset = 0; offset < length; offset += 64) {
            compress(h, ByteBuffer.wrap(padded, offset, 64));
        }
        ByteBuffer out = ByteBuffer.allocate(20);
        for (int word : h) {
            out.putInt(word);
        }
        return out.array();
    }

    /** The compression function: 80 steps that mix one block into the state h. */
    static void compress(int[] h, ByteBuffer block) {
        int[] w = new int[80];
        for (int t = 0; t < 16; t++) {
            w[t] = block.getInt();                                   // the block, as 16 words
        }
        for (int t = 16; t < 80; t++) {                              // the schedule: 64 more words
            w[t] = Integer.rotateLeft(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
        }
        int a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int t = 0; t < 80; t++) {
            int f, k;
            if (t < 20)      { f = (b & c) | (~b & d);          k = 0x5a827999; }   // choose
            else if (t < 40) { f = b ^ c ^ d;                   k = 0x6ed9eba1; }   // parity
            else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }   // majority
            else             { f = b ^ c ^ d;                   k = 0xca62c1d6; }   // parity
            int temp = Integer.rotateLeft(a, 5) + f + e + k + w[t];
            e = d; d = c; c = Integer.rotateLeft(b, 30); b = a; a = temp;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;       // feed-forward
    }
}
