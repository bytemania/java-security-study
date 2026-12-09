package com.crypto.ch3;

import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import org.bouncycastle.util.encoders.Hex;

/**
 * CTR, CFB, CFB8 and OFB built from the raw block function, printing every
 * intermediate value, then compared with the library.
 */
public class StreamingByHand {
    private static Cipher block;

    static void main() throws Exception {
        byte[] plain = Demo.UNALIGNED; // one block and nine bytes
        block = Cipher.getInstance("AES/ECB/NoPadding", "BC");
        block.init(Cipher.ENCRYPT_MODE, Demo.KEY);

        check("CTR", ctr(plain), Demo.NONCE, plain);
        check("CFB", cfb(plain), Demo.IV, plain);
        check("OFB", ofb(plain), Demo.IV, plain);
        check("CFB8", cfb8(plain), Demo.IV, plain);
    }

    /** S[i] = E(nonce || i), C[i] = P[i] xor S[i]. */
    private static byte[] ctr(byte[] plain) throws Exception {
        IO.println("CTR");
        byte[] out = new byte[plain.length];
        byte[] counter = Arrays.copyOf(Demo.NONCE, 16);
        for (int off = 0; off < plain.length; off += 16) {
            byte[] keyStream = block.doFinal(counter);
            trace(off / 16 + 1, "counter", counter, keyStream, plain, off, out);
            increment(counter);
        }
        return out;
    }

    /** S[i] = E(C[i-1]), with C[0] = IV. */
    private static byte[] cfb(byte[] plain) throws Exception {
        IO.println("CFB");
        byte[] out = new byte[plain.length];
        byte[] input = Demo.IV.clone();
        for (int off = 0; off < plain.length; off += 16) {
            byte[] keyStream = block.doFinal(input);
            trace(off / 16 + 1, "input", input, keyStream, plain, off, out);
            input = Arrays.copyOfRange(out, off, off + 16); // ciphertext
        }
        return out;
    }

    /** S[i] = E(S[i-1]), with S[0] = IV. The data never feeds back. */
    private static byte[] ofb(byte[] plain) throws Exception {
        IO.println("OFB");
        byte[] out = new byte[plain.length];
        byte[] input = Demo.IV.clone();
        for (int off = 0; off < plain.length; off += 16) {
            byte[] keyStream = block.doFinal(input);
            trace(off / 16 + 1, "input", input, keyStream, plain, off, out);
            input = keyStream;
        }
        return out;
    }

    /** One byte per step: the register holds the last 16 ciphertext bytes. */
    private static byte[] cfb8(byte[] plain) throws Exception {
        IO.println("CFB8 (first 3 of " + plain.length + " steps)");
        byte[] out = new byte[plain.length];
        byte[] register = Demo.IV.clone();
        for (int i = 0; i < plain.length; i++) {
            byte[] keyStream = block.doFinal(register);
            out[i] = (byte) (plain[i] ^ keyStream[0]); // only one byte is used
            if (i < 3) {
                IO.println("  byte " + (i + 1));
                line("register", register);
                line("key stream", keyStream);
                IO.println("    %-11s %02x xor %02x = %02x".formatted("p xor s[0]", plain[i], keyStream[0], out[i]));
            }
            // shift left by one byte and append the ciphertext byte
            System.arraycopy(register, 1, register, 0, 15);
            register[15] = out[i];
        }
        return out;
    }

    private static void trace(int number, String inputName, byte[] input,
            byte[] keyStream, byte[] plain, int off, byte[] out) {
        int length = Math.min(16, plain.length - off);
        for (int i = 0; i < length; i++) {
            out[off + i] = (byte) (plain[off + i] ^ keyStream[i]);
        }
        IO.println("  block " + number
                + (length < 16 ? " (partial: " + length + " bytes)" : ""));
        line(inputName, input);
        line("key stream", keyStream);
        line("plaintext", Arrays.copyOfRange(plain, off, off + length));
        line("ciphertext", Arrays.copyOfRange(out, off, off + length));
    }

    /** The counter occupies the last four bytes, most significant first. */
    private static void increment(byte[] counter) {
        for (int i = 15; i >= 12 && ++counter[i] == 0; i--) {
        }
    }

    private static void line(String label, byte[] value) {
        IO.println("    %-11s %s".formatted(label, Hex.toHexString(value)));
    }

    private static void check(String mode, byte[] byHand, byte[] iv,
            byte[] plain) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/" + mode + "/NoPadding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, new IvParameterSpec(iv));
        IO.println("  " + mode + " matches the library: "
                + Arrays.equals(byHand, cipher.doFinal(plain)));
        IO.println();
    }
}
