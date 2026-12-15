package com.crypto.ch6;

import java.nio.charset.StandardCharsets;
import java.util.function.Supplier;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.SCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;

/** How long one guess costs, for different settings. The numbers depend on the machine. */
public class CostDemo {
    static final byte[] PW = "correct horse".getBytes(StandardCharsets.UTF_8);
    static final byte[] SALT = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);

    static void time(String label, Supplier<byte[]> kdf) {
        kdf.get();                                         // warm up
        long start = System.nanoTime();
        int runs = 3;
        for (int i = 0; i < runs; i++) kdf.get();
        IO.println("%-34s %6d ms".formatted(label, (System.nanoTime() - start) / runs / 1_000_000));
    }

    static void main() throws Exception {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        for (int c : new int[] {1_000, 10_000, 100_000, 600_000, 1_200_000}) {
            time("PBKDF2-HMAC-SHA256, c = " + c, () -> {
                try {
                    return f.generateSecret(new PBEKeySpec("correct horse".toCharArray(), SALT, c, 256)).getEncoded();
                } catch (Exception e) { throw new IllegalStateException(e); }
            });
        }
        for (int log : new int[] {14, 15, 17, 18}) {
            time("scrypt, N = 2^" + log + ", r = 8, p = 1", () -> SCrypt.generate(PW, SALT, 1 << log, 8, 1, 32));
        }
        for (int mib : new int[] {19, 64, 256}) {
            time("Argon2id, " + mib + " MiB, t = 2, p = 1", () -> {
                Argon2Parameters p = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                        .withMemoryAsKB(mib * 1024).withIterations(2)
                        .withParallelism(1).withSalt(SALT).build();
                Argon2BytesGenerator g = new Argon2BytesGenerator();
                g.init(p);
                byte[] out = new byte[32];
                g.generateBytes(PW, out);
                return out;
            });
        }
    }
}
