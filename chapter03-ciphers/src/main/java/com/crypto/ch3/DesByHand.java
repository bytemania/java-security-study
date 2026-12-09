package com.crypto.ch3;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.util.encoders.Hex;

/**
 * DES and Triple-DES written for reading, not for use. Bit strings are held
 * in a long, and bit 1 is the leftmost bit, as in the specification.
 */
public class DesByHand {
    /** Initial permutation. */
    private static final int[] IP = {
        58,50,42,34,26,18,10, 2, 60,52,44,36,28,20,12, 4,
        62,54,46,38,30,22,14, 6, 64,56,48,40,32,24,16, 8,
        57,49,41,33,25,17, 9, 1, 59,51,43,35,27,19,11, 3,
        61,53,45,37,29,21,13, 5, 63,55,47,39,31,23,15, 7};
    /** Final permutation, the inverse of IP. */
    private static final int[] FP = new int[64];
    static {
        for (int i = 0; i < 64; i++) FP[IP[i] - 1] = i + 1;
    }
    /** Expansion of 32 bits to 48. */
    private static final int[] E = {
        32, 1, 2, 3, 4, 5,  4, 5, 6, 7, 8, 9,  8, 9,10,11,12,13,
        12,13,14,15,16,17, 16,17,18,19,20,21, 20,21,22,23,24,25,
        24,25,26,27,28,29, 28,29,30,31,32, 1};
    /** Permutation applied to the S-box output. */
    private static final int[] P = {
        16, 7,20,21,29,12,28,17,  1,15,23,26, 5,18,31,10,
         2, 8,24,14,32,27, 3, 9, 19,13,30, 6,22,11, 4,25};
    /** Key schedule: drop the parity bits, 64 to 56. */
    private static final int[] PC1 = {
        57,49,41,33,25,17, 9,  1,58,50,42,34,26,18,
        10, 2,59,51,43,35,27, 19,11, 3,60,52,44,36,
        63,55,47,39,31,23,15,  7,62,54,46,38,30,22,
        14, 6,61,53,45,37,29, 21,13, 5,28,20,12, 4};
    /** Key schedule: choose a 48-bit round key from 56 bits. */
    private static final int[] PC2 = {
        14,17,11,24, 1, 5,  3,28,15, 6,21,10, 23,19,12, 4,26, 8,
        16, 7,27,20,13, 2, 41,52,31,37,47,55, 30,40,51,45,33,48,
        44,49,39,56,34,53, 46,42,50,36,29,32};
    private static final int[] SHIFTS =
        {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};

    /** Eight S-boxes. Each string is one row: 16 values as hex digits. */
    private static final String[][] SBOX = {
        {"E4D12FB83A6C5907", "0F74E2D1A6CB9538",
         "41E8D62BFC973A50", "FC8249175B3EA06D"},
        {"F18E6B34972DC05A", "3D47F28EC01A69B5",
         "0E7BA4D158C6932F", "D8A13F42B67C05E9"},
        {"A09E63F51DC7B428", "D709346A285ECBF1",
         "D6498F30B12C5AE7", "1AD069874FE3B52C"},
        {"7DE3069A1285BC4F", "D8B56F03472C1AE9",
         "A690CB7DF13E5284", "3F06A1D8945BC72E"},
        {"2C417AB6853FD0E9", "EB2C47D150FA3986",
         "421BAD78F9C5630E", "B8C71E2D6F09A453"},
        {"C1AF92680D34E75B", "AF427C9561DE0B38",
         "9EF528C3704A1DB6", "432C95FABE17608D"},
        {"4B2EF08D3C975A61", "D0B7491AE35C2F86",
         "14BDC37EAF680592", "6BD814A7950FE23C"},
        {"D2846FB1A93E50C7", "1FD8A374C56B0E92",
         "7B419CE206ADF358", "21E74A8DFC90356B"}};

    static void main() throws Exception {
        long key = 0x133457799BBCDFF1L;
        long block = 0x0123456789ABCDEFL;

        IO.println("DES");
        long[] keys = roundKeys(key);
        show("input", block);
        IO.println("  %-10s %012x".formatted("key 1", keys[0]));
        long encrypted = des(block, keys, true);
        show("encrypted", encrypted);
        show("decrypted", des(encrypted, reverse(keys), false));
        show("JDK DES", jdk("DES", block, key));

        IO.println("Triple-DES");
        long k2 = 0x23456789ABCDEF01L;
        long k3 = 0x456789ABCDEF0123L;
        long triple = tripleEncrypt(block, key, k2, k3);
        show("encrypted", triple);
        show("decrypted", tripleDecrypt(triple, key, k2, k3));
        show("JDK DESede", jdk("DESede", block, key, k2, k3));
        show("K1=K2=K3", tripleEncrypt(block, key, key, key));
    }

    /** Encrypt with K1, decrypt with K2, encrypt with K3. */
    private static long tripleEncrypt(long block, long k1, long k2, long k3) {
        long a = des(block, roundKeys(k1), false);
        long b = des(a, reverse(roundKeys(k2)), false);
        return des(b, roundKeys(k3), false);
    }

    private static long tripleDecrypt(long block, long k1, long k2, long k3) {
        long b = des(block, reverse(roundKeys(k3)), false);
        long a = des(b, roundKeys(k2), false);
        return des(a, reverse(roundKeys(k1)), false);
    }

    /** One DES operation. The order of the round keys sets the direction. */
    private static long des(long block, long[] keys, boolean trace) {
        long permuted = permute(block, 64, IP);
        int left = (int) (permuted >>> 32);
        int right = (int) permuted;
        for (int round = 0; round < 16; round++) {
            int next = left ^ f(right, keys[round], trace && round == 0);
            left = right;
            right = next;
            if (trace && round == 0) show("L1 R1", join(left, right));
        }
        // the halves are swapped once more before the final permutation
        return permute(join(right, left), 64, FP);
    }

    /** The round function: expand, add the key, substitute, permute. */
    private static int f(int half, long roundKey, boolean trace) {
        long mixed = permute(half & 0xffffffffL, 32, E) ^ roundKey;
        int substituted = 0;
        for (int box = 0; box < 8; box++) {
            int six = (int) (mixed >>> (42 - 6 * box)) & 0x3f;
            int row = ((six >> 4) & 2) | (six & 1); // outer two bits
            int column = (six >> 1) & 0xf;          // middle four bits
            int value = Character.digit(SBOX[box][row].charAt(column), 16);
            substituted = (substituted << 4) | value;
        }
        int result = (int) permute(substituted & 0xffffffffL, 32, P);
        if (trace) {
            IO.println("  %-10s %012x".formatted("E(R0)^K1", mixed));
            IO.println("  %-10s %08x".formatted("S-boxes", substituted));
            IO.println("  %-10s %08x".formatted("f", result));
        }
        return result;
    }

    /** The key schedule: sixteen 48-bit round keys. */
    private static long[] roundKeys(long key) {
        long chosen = permute(key, 64, PC1);
        int c = (int) (chosen >>> 28);
        int d = (int) chosen & 0x0fffffff;
        long[] keys = new long[16];
        for (int round = 0; round < 16; round++) {
            c = rotate28(c, SHIFTS[round]);
            d = rotate28(d, SHIFTS[round]);
            keys[round] = permute(((long) c << 28) | d, 56, PC2);
        }
        return keys;
    }

    /** Output bit i is the input bit named by table[i]. */
    private static long permute(long value, int width, int[] table) {
        long result = 0;
        for (int position : table) {
            result = (result << 1) | ((value >>> (width - position)) & 1);
        }
        return result;
    }

    private static int rotate28(int half, int n) {
        return ((half << n) | (half >>> (28 - n))) & 0x0fffffff;
    }

    private static long[] reverse(long[] keys) {
        long[] reversed = new long[keys.length];
        for (int i = 0; i < keys.length; i++) {
            reversed[i] = keys[keys.length - 1 - i];
        }
        return reversed;
    }

    private static long join(int left, int right) {
        return ((long) left << 32) | (right & 0xffffffffL);
    }

    private static long jdk(String name, long block, long... keys)
            throws Exception {
        byte[] key = new byte[8 * keys.length];
        for (int i = 0; i < keys.length; i++) {
            System.arraycopy(bytes(keys[i]), 0, key, 8 * i, 8);
        }
        Cipher cipher = Cipher.getInstance(name + "/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, name));
        return Long.parseUnsignedLong(
                Hex.toHexString(cipher.doFinal(bytes(block))), 16);
    }

    private static byte[] bytes(long value) {
        return Hex.decode(String.format("%016x", value));
    }

    private static void show(String step, long value) {
        IO.println("  %-10s %016x".formatted(step, value));
    }
}
