package com.crypto.ch6;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.SCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;

/** scrypt and Argon2id from Bouncy Castle, checked against the test vectors of RFC 7914 and RFC 9106. */
public class MemoryHard {
    static final HexFormat HEX = HexFormat.of();

    static byte[] scrypt(String password, String salt, int n, int r, int p, int length) {
        return SCrypt.generate(password.getBytes(StandardCharsets.UTF_8),
                salt.getBytes(StandardCharsets.UTF_8), n, r, p, length);
    }

    static byte[] argon2id(byte[] password, byte[] salt, int memoryKiB, int passes, int lanes, int length) {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(memoryKiB).withIterations(passes).withParallelism(lanes)
                .withSalt(salt).build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(params);
        byte[] out = new byte[length];
        generator.generateBytes(password, out);
        return out;
    }

    static void main() {
        // RFC 7914, section 12, second vector: N = 1024, r = 8, p = 16
        byte[] k = scrypt("password", "NaCl", 1024, 8, 16, 64);
        IO.println("scrypt RFC 7914 : " + HEX.formatHex(k).startsWith("fdbabe1c9d3472007856e7190d01e9fe"));
        IO.println("scrypt memory   : " + (128L * 1024 * 8 / 1024) + " KiB for N=1024, r=8");
        IO.println("scrypt N=2^17   : " + (128L * (1 << 17) * 8 / (1 << 20)) + " MiB for r=8");

        byte[] key = scrypt("correct horse", "0123456789abcdef", 1 << 15, 8, 1, 32);
        IO.println("scrypt key      : " + HEX.formatHex(key));

        // Argon2id with the parameters of RFC 9106, but without the optional secret and data
        byte[] a = argon2id("correct horse".getBytes(StandardCharsets.UTF_8),
                "0123456789abcdef".getBytes(StandardCharsets.UTF_8), 19 * 1024, 2, 1, 32);
        IO.println("argon2id key    : " + HEX.formatHex(a));

        // The official vector also uses a secret and associated data, so it needs the builder calls
        Argon2Parameters vec = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(32).withIterations(3).withParallelism(4)
                .withSalt(filled(16, 2)).withSecret(filled(8, 3)).withAdditional(filled(12, 4)).build();
        Argon2BytesGenerator g = new Argon2BytesGenerator();
        g.init(vec);
        byte[] tag = new byte[32];
        g.generateBytes(filled(32, 1), tag);
        IO.println("argon2 RFC 9106 : " + HEX.formatHex(tag).equals(
                "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
    }

    static byte[] filled(int n, int value) {
        byte[] b = new byte[n];
        java.util.Arrays.fill(b, (byte) value);
        return b;
    }
}
