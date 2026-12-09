package com.crypto.ch3;

import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;

/** Builds CBC and CTR from the raw block function, to show how they work. */
public class ModesByHand {
    static void main() throws Exception {
        byte[] plain = Demo.TWO_BLOCKS;
        Cipher block = Cipher.getInstance("AES/ECB/NoPadding", "BC");
        block.init(Cipher.ENCRYPT_MODE, Demo.KEY);

        // CBC: C[i] = E(P[i] xor C[i-1]), with C[-1] = IV
        byte[] cbc = new byte[plain.length];
        byte[] previous = Demo.IV;
        for (int off = 0; off < plain.length; off += 16) {
            previous = block.doFinal(xor(plain, off, previous, 16));
            System.arraycopy(previous, 0, cbc, off, 16);
        }

        // CTR: C[i] = P[i] xor E(nonce || counter)
        byte[] ctr = new byte[plain.length];
        byte[] counter = Arrays.copyOf(Demo.NONCE, 16);
        for (int off = 0; off < plain.length; off += 16) {
            byte[] keyStream = block.doFinal(counter);
            System.arraycopy(xor(plain, off, keyStream, 16), 0, ctr, off, 16);
            counter[15]++; // enough for fewer than 256 blocks
        }

        check("CBC", cbc, Demo.IV);
        check("CTR", ctr, Demo.NONCE);
    }

    private static byte[] xor(byte[] a, int offset, byte[] b, int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = (byte) (a[offset + i] ^ b[i]);
        }
        return out;
    }

    private static void check(String mode, byte[] byHand, byte[] iv)
            throws Exception {
        Cipher cipher = Cipher.getInstance("AES/" + mode + "/NoPadding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, new IvParameterSpec(iv));
        boolean same = Arrays.equals(byHand, cipher.doFinal(Demo.TWO_BLOCKS));
        IO.println(mode + " by hand matches the library: " + same);
    }
}
