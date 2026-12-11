package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

/** SHA3-256 written out step by step (educational only), checked against the JDK. */
public class Sha3ByHand {
    private static final int RATE = 136;                  // 1088 of the 1600 bits
    private static final long[] ROUND_CONSTANTS = roundConstants();
    private static final int[] ROTATIONS = rotations();   // by x + 5y

    static void main() throws Exception {
        for (String text : new String[] {"abc", "a".repeat(135), "a".repeat(136)}) {
            byte[] message = text.getBytes(StandardCharsets.US_ASCII);
            byte[] mine = sha3_256(message);
            byte[] jdk = MessageDigest.getInstance("SHA3-256").digest(message);
            int blocks = message.length / RATE + 1;
            IO.println("%3d bytes -> %d block(s) absorbed, same as JDK: %b".formatted(message.length, blocks, Arrays.equals(mine, jdk)));
        }
        byte[] abc = "abc".getBytes(StandardCharsets.US_ASCII);
        IO.println("SHA3-256(abc): " + HexFormat.of().formatHex(sha3_256(abc)));
        IO.println("first round constant %016x".formatted(ROUND_CONSTANTS[0]));
    }

    static byte[] sha3_256(byte[] message) {
        // Padding: the bits 01 of SHA-3 and a one bit give 0x06; the last byte gets a final one bit
        int length = (message.length / RATE + 1) * RATE;
        byte[] padded = Arrays.copyOf(message, length);
        padded[message.length] ^= 0x06;
        padded[length - 1] ^= (byte) 0x80;

        long[] state = new long[25];                       // 1600 bits as 25 lanes of 64 bits
        for (int offset = 0; offset < length; offset += RATE) {
            for (int i = 0; i < RATE / 8; i++) {           // absorb: XOR the block into the rate part
                state[i] ^= littleEndian(padded, offset + 8 * i);
            }
            permute(state);                                // then scramble the whole state
        }
        byte[] out = new byte[32];                         // squeeze: read from the rate part
        for (int i = 0; i < 32; i++) {
            out[i] = (byte) (state[i / 8] >>> (8 * (i % 8)));
        }
        return out;
    }

    /** Keccak-f[1600]: 24 rounds of five steps. */
    static void permute(long[] a) {
        for (int round = 0; round < 24; round++) {
            long[] c = new long[5];
            for (int x = 0; x < 5; x++) {                  // theta: mix every column into its neighbours
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for (int x = 0; x < 5; x++) {
                long d = c[(x + 4) % 5] ^ Long.rotateLeft(c[(x + 1) % 5], 1);
                for (int y = 0; y < 25; y += 5) {
                    a[x + y] ^= d;
                }
            }
            long[] b = new long[25];
            for (int x = 0; x < 5; x++) {                  // rho and pi: rotate every lane and move it
                for (int y = 0; y < 5; y++) {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = Long.rotateLeft(a[x + 5 * y], ROTATIONS[x + 5 * y]);
                }
            }
            for (int y = 0; y < 25; y += 5) {              // chi: the only non-linear step
                for (int x = 0; x < 5; x++) {
                    a[x + y] = b[x + y] ^ (~b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
                }
            }
            a[0] ^= ROUND_CONSTANTS[round];                // iota: a different constant in each round
        }
    }

    static long littleEndian(byte[] data, int offset) {
        long value = 0;
        for (int i = 7; i >= 0; i--) {
            value = (value << 8) | (data[offset + i] & 0xff);
        }
        return value;
    }

    /** The 24 round constants come from a small shift register. */
    static long[] roundConstants() {
        long[] constants = new long[24];
        int register = 1;
        for (int round = 0; round < 24; round++) {
            for (int j = 0; j < 7; j++) {
                if ((register & 1) != 0) {
                    constants[round] |= 1L << ((1 << j) - 1);
                }
                register = ((register << 1) ^ ((register & 0x80) != 0 ? 0x71 : 0)) & 0xff;
            }
        }
        return constants;
    }

    /** The rotation of each lane in rho. */
    static int[] rotations() {
        int[] r = new int[25];
        int x = 1, y = 0;
        for (int t = 0; t < 24; t++) {
            r[x + 5 * y] = ((t + 1) * (t + 2) / 2) % 64;
            int next = (2 * x + 3 * y) % 5;
            x = y;
            y = next;
        }
        return r;
    }
}
