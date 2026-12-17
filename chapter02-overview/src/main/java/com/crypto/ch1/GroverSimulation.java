package com.crypto.ch1;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Simulates Grover's search for the 16 unknown bits of an AES key. */
public class GroverSimulation {
    static void main() throws Exception {
        byte[] key = new byte[16];                   // 14 bytes known to the attacker
        Arrays.fill(key, (byte) 0x2a);
        int secret = 0xb7e1;                         // the 16 bits to find
        byte[] plain = "attack at dawn!!".getBytes(StandardCharsets.US_ASCII);
        byte[] cipher = aes(key, secret, plain);

        int n = 1 << 16;
        boolean[] marked = new boolean[n];           // the oracle, found classically
        int matches = 0;
        for (int k = 0; k < n; k++) {
            marked[k] = Arrays.equals(aes(key, k, plain), cipher);
            if (marked[k]) matches++;
        }

        double[] amp = new double[n];
        Arrays.fill(amp, 1 / Math.sqrt(n));          // uniform superposition
        double theta = Math.asin(1 / Math.sqrt(n));
        int best = (int) Math.floor(Math.PI / 4 * Math.sqrt(n));
        IO.println("Keys: " + n + ", matching: " + matches
            + ", classical average: " + n / 2 + " tries, Grover: " + best);
        for (int i = 1; i <= 2 * best; i++) {
            double sum = 0;
            for (int k = 0; k < n; k++) {
                if (marked[k]) amp[k] = -amp[k];     // oracle: flip the sign
                sum += amp[k];
            }
            double mean = sum / n;
            for (int k = 0; k < n; k++) amp[k] = 2 * mean - amp[k];  // diffusion
            if (i % 50 == 0 || i == best || i == 2 * best) {
                IO.println("after %3d: P(secret) = %.5f, formula %.5f".formatted(i,
                    amp[secret] * amp[secret],
                    Math.pow(Math.sin((2 * i + 1) * theta), 2)));
            }
        }
    }

    static byte[] aes(byte[] key, int guess, byte[] plain) throws Exception {
        byte[] k = key.clone();
        k[14] = (byte) (guess >>> 8);
        k[15] = (byte) guess;
        Cipher c = Cipher.getInstance("AES/ECB/NoPadding");      // one block
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k, "AES"));
        return c.doFinal(plain);
    }
}
