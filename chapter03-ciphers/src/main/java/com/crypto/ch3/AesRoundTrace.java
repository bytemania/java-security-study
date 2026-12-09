package com.crypto.ch3;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.util.encoders.Hex;

/**
 * AES-128 written for reading, not for use: table look-ups like these leak
 * timing information. Values are those of FIPS 197, Appendix B.
 */
public class AesRoundTrace {
    private static final int[] SBOX = new int[256];
    private static final int[] INV_SBOX = new int[256];
    static {
        for (int x = 0; x < 256; x++) {
            int inverse = 0;
            for (int y = 1; y < 256; y++) {
                if (multiply(x, y) == 1) inverse = y;
            }
            int s = inverse;
            for (int r = 1; r <= 4; r++) {
                s ^= ((inverse << r) | (inverse >>> (8 - r))) & 0xff;
            }
            SBOX[x] = s ^ 0x63;
            INV_SBOX[SBOX[x]] = x; // the same table read backwards
        }
    }

    private static final int[][] MIX =
            {{2, 3, 1, 1}, {1, 2, 3, 1}, {1, 1, 2, 3}, {3, 1, 1, 2}};
    private static final int[][] INV_MIX =
            {{14, 11, 13, 9}, {9, 14, 11, 13}, {13, 9, 14, 11}, {11, 13, 9, 14}};

    static void main() throws Exception {
        byte[] key = Hex.decode("2b7e151628aed2a6abf7158809cf4f3c");
        byte[] input = Hex.decode("3243f6a8885a308d313198a2e0370734");
        byte[][] roundKeys = expandKey(key);

        IO.println("Encrypt");
        show("input", input);
        byte[] encrypted = encrypt(input, roundKeys);
        show("output", encrypted);

        IO.println("Decrypt");
        byte[] decrypted = decrypt(encrypted, roundKeys);
        show("output", decrypted);

        Cipher jdk = Cipher.getInstance("AES/ECB/NoPadding");
        jdk.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        IO.println("Check");
        show("JDK AES", jdk.doFinal(input));
    }

    private static byte[] encrypt(byte[] block, byte[][] roundKeys) {
        byte[] state = block.clone();
        addRoundKey(state, roundKeys[0]);
        show("whitening", state);

        for (int round = 1; round <= 10; round++) {
            boolean trace = round == 1;
            substitute(state, SBOX);
            if (trace) show("SubBytes", state);
            state = shiftRows(state, 1);
            if (trace) show("ShiftRows", state);
            if (round < 10) mixColumns(state, MIX); // not in the last round
            if (trace) show("MixColumns", state);
            addRoundKey(state, roundKeys[round]);
            if (trace) show("AddRoundKey", state);
        }
        return state;
    }

    /** The inverse steps, in reverse order, with the round keys backwards. */
    private static byte[] decrypt(byte[] block, byte[][] roundKeys) {
        byte[] state = block.clone();

        for (int round = 10; round >= 1; round--) {
            boolean trace = round == 1; // undoes the round traced above
            addRoundKey(state, roundKeys[round]); // XOR is its own inverse
            if (trace) show("-RoundKey", state);
            if (round < 10) mixColumns(state, INV_MIX);
            if (trace) show("InvMix", state);
            state = shiftRows(state, 3); // left by 3r is right by r
            if (trace) show("InvShift", state);
            substitute(state, INV_SBOX);
            if (trace) show("InvSub", state);
        }
        addRoundKey(state, roundKeys[0]);
        return state;
    }

    /** The key schedule: 11 round keys from one 16-byte key. */
    private static byte[][] expandKey(byte[] key) {
        byte[][] keys = new byte[11][];
        keys[0] = key.clone();
        for (int round = 1, rcon = 1; round <= 10; round++) {
            byte[] k = keys[round - 1].clone();
            for (int i = 0; i < 4; i++) {
                k[i] ^= (byte) SBOX[k[12 + (i + 1) % 4] & 0xff];
            }
            k[0] ^= (byte) rcon;
            for (int i = 4; i < 16; i++) k[i] ^= k[i - 4];
            keys[round] = k;
            rcon = multiply(rcon, 2);
        }
        return keys;
    }

    /** Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1. */
    private static int multiply(int a, int b) {
        int product = 0;
        for (; b != 0; b >>= 1) {
            if ((b & 1) != 0) product ^= a;
            a <<= 1;
            if ((a & 0x100) != 0) a ^= 0x11b;
        }
        return product;
    }

    private static void substitute(byte[] state, int[] box) {
        for (int i = 0; i < 16; i++) state[i] = (byte) box[state[i] & 0xff];
    }

    /** The state is stored column by column: byte = row + 4 * column. */
    private static byte[] shiftRows(byte[] s, int step) {
        byte[] out = new byte[16];
        for (int row = 0; row < 4; row++) {
            for (int col = 0; col < 4; col++) {
                out[row + 4 * col] = s[row + 4 * ((col + step * row) % 4)];
            }
        }
        return out;
    }

    private static void mixColumns(byte[] s, int[][] matrix) {
        for (int col = 0; col < 4; col++) {
            int[] in = new int[4];
            for (int i = 0; i < 4; i++) in[i] = s[4 * col + i] & 0xff;
            for (int row = 0; row < 4; row++) {
                int v = 0;
                for (int i = 0; i < 4; i++) v ^= multiply(matrix[row][i], in[i]);
                s[4 * col + row] = (byte) v;
            }
        }
    }

    private static void addRoundKey(byte[] state, byte[] roundKey) {
        for (int i = 0; i < 16; i++) state[i] ^= roundKey[i];
    }

    private static void show(String step, byte[] state) {
        IO.println("  %-11s %s".formatted(step, Hex.toHexString(state)));
    }
}
