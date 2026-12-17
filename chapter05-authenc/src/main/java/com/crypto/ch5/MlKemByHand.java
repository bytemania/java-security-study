package com.crypto.ch5;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.KEM;
import org.bouncycastle.crypto.digests.SHAKEDigest;

/** ML-KEM-768 (FIPS 203) by hand, checked against ACVP and the JDK. */
class MlKemByHand {
    static final int N = 256, Q = 3329, K = 3, ETA1 = 2, ETA2 = 2, DU = 10, DV = 4;
    static final int[] ZETA = new int[128], GAMMA = new int[128];

    static {                              // zeta = 17, a 256th root of unity mod q
        for (int i = 0; i < 128; i++) {
            int br = Integer.reverse(i) >>> 25;          // BitRev7(i)
            ZETA[i] = pow(17, br);
            GAMMA[i] = pow(17, 2 * br + 1);
        }
    }

    // ---------------- ML-KEM: Algorithms 16 to 18 ----------------

    /** Returns {ek, dk} from the 64-byte seed d || z. */
    static byte[][] keyGen(byte[] d, byte[] z) throws Exception {
        byte[] g = sha3("SHA3-512", d, new byte[] {K});          // (rho, sigma)
        byte[] rho = Arrays.copyOf(g, 32), sigma = Arrays.copyOfRange(g, 32, 64);
        int[][][] a = matrix(rho);
        int[][] s = new int[K][], e = new int[K][];
        for (int i = 0; i < K; i++) s[i] = ntt(cbd(prf(sigma, i, ETA1), ETA1));
        for (int i = 0; i < K; i++) e[i] = ntt(cbd(prf(sigma, K + i, ETA1), ETA1));
        byte[] ek = new byte[0], dkPke = new byte[0];
        for (int i = 0; i < K; i++) {                           // t = A s + e
            int[] t = e[i];
            for (int j = 0; j < K; j++) t = add(t, mul(a[i][j], s[j]));
            ek = cat(ek, encode(t, 12));
            dkPke = cat(dkPke, encode(s[i], 12));
        }
        ek = cat(ek, rho);
        return new byte[][] {ek, cat(dkPke, ek, sha3("SHA3-256", ek), z)};
    }

    /** Returns {K, c}: the shared secret and the ciphertext for the message m. */
    static byte[][] encaps(byte[] ek, byte[] m) throws Exception {
        byte[] g = sha3("SHA3-512", m, sha3("SHA3-256", ek));   // (K, r)
        return new byte[][] {Arrays.copyOf(g, 32),
                encrypt(ek, m, Arrays.copyOfRange(g, 32, 64))};
    }

    static byte[] decaps(byte[] dk, byte[] c) throws Exception {
        byte[] ek = Arrays.copyOfRange(dk, 384 * K, 768 * K + 32);
        byte[] h = Arrays.copyOfRange(dk, 768 * K + 32, 768 * K + 64);
        byte[] z = Arrays.copyOfRange(dk, 768 * K + 64, 768 * K + 96);
        byte[] m = encode(compress(noisy(dk, c), 1), 1);        // K-PKE.Decrypt
        byte[] g = sha3("SHA3-512", m, h);                      // (K', r')
        byte[] again = encrypt(ek, m, Arrays.copyOfRange(g, 32, 64));
        return MessageDigest.isEqual(c, again)                  // implicit rejection:
                ? Arrays.copyOf(g, 32) : shake(256, 32, z, c);  // J(z || c)
    }

    // ---------------- K-PKE: Algorithms 14 and 15 ----------------

    static byte[] encrypt(byte[] ek, byte[] m, byte[] r) throws Exception {
        int[][][] a = matrix(Arrays.copyOfRange(ek, 384 * K, 384 * K + 32));
        int[][] y = new int[K][];
        for (int i = 0; i < K; i++) y[i] = ntt(cbd(prf(r, i, ETA1), ETA1));
        byte[] c = new byte[0];
        for (int i = 0; i < K; i++) {                           // u = A^T y + e1
            int[] u = new int[N];
            for (int j = 0; j < K; j++) u = add(u, mul(a[j][i], y[j]));
            u = add(invNtt(u), cbd(prf(r, K + i, ETA2), ETA2));
            c = cat(c, encode(compress(u, DU), DU));
        }
        int[] v = new int[N];                                   // v = t^T y + e2 + mu
        for (int i = 0; i < K; i++)
            v = add(v, mul(decode(Arrays.copyOfRange(ek, 384 * i, 384 * i + 384), 12),
                    y[i]));
        int[] mu = decompress(decode(m, 1), 1);                 // bit 1 -> 1665
        v = add(add(invNtt(v), cbd(prf(r, 2 * K, ETA2), ETA2)), mu);
        return cat(c, encode(compress(v, DV), DV));
    }

    /** w = v - s^T u, which is mu plus a small noise; rounding it gives m. */
    static int[] noisy(byte[] dk, byte[] c) {
        int[] su = new int[N];
        for (int i = 0; i < K; i++) {
            byte[] ui = Arrays.copyOfRange(c, 320 * i, 320 * i + 320);
            byte[] si = Arrays.copyOfRange(dk, 384 * i, 384 * i + 384);
            su = add(su, mul(decode(si, 12), ntt(decompress(decode(ui, DU), DU))));
        }
        byte[] vb = Arrays.copyOfRange(c, 320 * K, c.length);
        int[] v = decompress(decode(vb, DV), DV);
        return sub(v, invNtt(su));
    }

    // ---------------- Sampling: Algorithms 7 and 8 ----------------

    /** A[i][j] = SampleNTT(rho || j || i): 12-bit values below q from SHAKE128. */
    static int[][][] matrix(byte[] rho) {
        int[][][] a = new int[K][K][N];
        for (int i = 0; i < K; i++)
            for (int j = 0; j < K; j++) {
                SHAKEDigest xof = new SHAKEDigest(128);
                xof.update(cat(rho, new byte[] {(byte) j, (byte) i}), 0, 34);
                byte[] b = new byte[3];
                for (int n = 0; n < N; ) {
                    xof.doOutput(b, 0, 3);
                    int d1 = (b[0] & 0xff) | (b[1] & 0x0f) << 8;
                    int d2 = (b[1] & 0xff) >> 4 | (b[2] & 0xff) << 4;
                    if (d1 < Q) a[i][j][n++] = d1;
                    if (d2 < Q && n < N) a[i][j][n++] = d2;
                }
            }
        return a;
    }

    static byte[] prf(byte[] seed, int n, int eta) {
        return shake(256, 64 * eta, seed, new byte[] {(byte) n});
    }

    /** Centred binomial: (sum of eta bits) - (sum of eta bits), in [-eta, eta]. */
    static int[] cbd(byte[] b, int eta) {
        int[] f = new int[N];
        for (int i = 0; i < N; i++) {
            int x = 0;
            for (int j = 0; j < eta; j++)
                x += bit(b, 2 * i * eta + j) - bit(b, 2 * i * eta + eta + j);
            f[i] = (x + Q) % Q;
        }
        return f;
    }

    // ---------------- NTT: Algorithms 9 to 12 ----------------

    static int[] ntt(int[] f) {
        int[] a = f.clone();
        int k = 1;
        for (int len = 128; len >= 2; len /= 2)
            for (int start = 0; start < N; start += 2 * len) {
                int z = ZETA[k++];
                for (int j = start; j < start + len; j++) {
                    int t = z * a[j + len] % Q;
                    a[j + len] = (a[j] - t + Q) % Q;
                    a[j] = (a[j] + t) % Q;
                }
            }
        return a;
    }

    static int[] invNtt(int[] f) {
        int[] a = f.clone();
        int k = 127;
        for (int len = 2; len <= 128; len *= 2)
            for (int start = 0; start < N; start += 2 * len) {
                int z = ZETA[k--];
                for (int j = start; j < start + len; j++) {
                    int t = a[j];
                    a[j] = (t + a[j + len]) % Q;
                    a[j + len] = z * ((a[j + len] - t + Q) % Q) % Q;
                }
            }
        for (int j = 0; j < N; j++) a[j] = a[j] * 3303 % Q;     // 3303 = 128^-1 mod q
        return a;
    }

    /** Product in the NTT domain: 128 products modulo X^2 - zeta^(2 BitRev7(i)+1). */
    static int[] mul(int[] a, int[] b) {
        int[] c = new int[N];
        for (int i = 0; i < 128; i++) {
            int a0 = a[2 * i], a1 = a[2 * i + 1], b0 = b[2 * i], b1 = b[2 * i + 1];
            c[2 * i] = (a0 * b0 + a1 * b1 % Q * GAMMA[i]) % Q;
            c[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
        }
        return c;
    }

    // ---------------- Compression and encoding: Section 4.2.1 ----------------

    static int[] compress(int[] x, int d) {      // round(2^d x / q) mod 2^d
        int[] y = new int[N];
        for (int i = 0; i < N; i++)
            y[i] = (int) ((((long) x[i] << (d + 1)) + Q) / (2 * Q) & ((1 << d) - 1));
        return y;
    }

    static int[] decompress(int[] y, int d) {    // round(q y / 2^d)
        int[] x = new int[N];
        for (int i = 0; i < N; i++) x[i] = (y[i] * Q + (1 << (d - 1))) >> d;
        return x;
    }

    static byte[] encode(int[] f, int d) {       // d bits per value, low bit first
        byte[] b = new byte[32 * d];
        for (int i = 0; i < N * d; i++)
            b[i / 8] |= (byte) ((f[i / d] >> (i % d) & 1) << (i % 8));
        return b;
    }

    static int[] decode(byte[] b, int d) {
        int[] f = new int[N];
        for (int i = 0; i < N * d; i++) f[i / d] |= bit(b, i) << (i % d);
        if (d == 12) for (int i = 0; i < N; i++) f[i] %= Q;
        return f;
    }

    // ---------------- Helpers ----------------

    static int bit(byte[] b, int i) {
        return b[i / 8] >> (i % 8) & 1;
    }

    static int pow(int b, int e) {
        int r = 1;
        for (int i = 0; i < e; i++) r = r * b % Q;
        return r;
    }

    static int[] add(int[] a, int[] b) {
        int[] c = new int[N];
        for (int i = 0; i < N; i++) c[i] = (a[i] + b[i]) % Q;
        return c;
    }

    static int[] sub(int[] a, int[] b) {
        int[] c = new int[N];
        for (int i = 0; i < N; i++) c[i] = (a[i] - b[i] + Q) % Q;
        return c;
    }

    static byte[] sha3(String alg, byte[]... parts) throws Exception {
        MessageDigest md = MessageDigest.getInstance(alg);
        for (byte[] p : parts) md.update(p);
        return md.digest();
    }

    static byte[] shake(int bits, int len, byte[]... parts) {
        SHAKEDigest xof = new SHAKEDigest(bits);
        for (byte[] p : parts) xof.update(p, 0, p.length);
        byte[] out = new byte[len];
        xof.doFinal(out, 0, len);
        return out;
    }

    static byte[] cat(byte[]... parts) {
        byte[] out = new byte[0];
        for (byte[] p : parts) {
            int n = out.length;
            out = Arrays.copyOf(out, n + p.length);
            System.arraycopy(p, 0, out, n, p.length);
        }
        return out;
    }

    // ---------------- Checks ----------------

    static void main() throws Exception {
        HexFormat hex = HexFormat.of();
        // ACVP ML-KEM keyGen, ML-KEM-768 test case 26: seeds and SHA-256 of ek
        byte[][] kp = keyGen(hex.parseHex(D26), hex.parseHex(Z26));
        IO.println("ACVP tcId 26, ek and dk match: "
                + (hex.formatHex(sha3("SHA-256", kp[0])).equals(EK26)
                && hex.formatHex(sha3("SHA-256", kp[1])).equals(DK26)));

        // The JDK: its private key holds the seed d || z (PKCS#8, seed form)
        KeyPair jdk = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        byte[] p8 = jdk.getPrivate().getEncoded();
        byte[] spki = jdk.getPublic().getEncoded();
        byte[][] mine = keyGen(Arrays.copyOfRange(p8, p8.length - 64, p8.length - 32),
                Arrays.copyOfRange(p8, p8.length - 32, p8.length));
        byte[] ek = mine[0], dk = mine[1];
        byte[] jdkEk = Arrays.copyOfRange(spki, spki.length - ek.length, spki.length);
        IO.println("ek %d, dk %d bytes; same ek as the JDK: %b".formatted(ek.length,
                dk.length, Arrays.equals(ek, jdkEk)));

        KEM.Encapsulated fromJdk = KEM.getInstance("ML-KEM")
                .newEncapsulator(jdk.getPublic()).encapsulate();
        IO.println("JDK encapsulates, decapsulated by hand: " + Arrays.equals(
                fromJdk.key().getEncoded(), decaps(dk, fromJdk.encapsulation())));

        byte[] m = new byte[32];
        new SecureRandom().nextBytes(m);
        byte[][] kc = encaps(ek, m);
        KEM.Decapsulator jdkDec = KEM.getInstance("ML-KEM").newDecapsulator(
                jdk.getPrivate());
        IO.println("c %d bytes, encapsulated by hand, JDK gets K: %b".formatted(
                kc[1].length, Arrays.equals(kc[0], jdkDec.decapsulate(kc[1])
                        .getEncoded())));

        byte[] bad = kc[1].clone();
        bad[0] ^= 1;                            // implicit rejection: K = J(z || c)
        byte[] z = Arrays.copyOfRange(dk, dk.length - 32, dk.length);
        byte[] rejected = decaps(dk, bad);
        IO.println("changed c: by hand = JDK = J(z || c): "
                + (Arrays.equals(rejected, jdkDec.decapsulate(bad).getEncoded())
                && Arrays.equals(rejected, shake(256, 32, z, bad))));

        // The noise in w = v - s^T u, over 1000 encapsulations
        int worst = 0;
        for (int t = 0; t < 1000; t++) {
            new SecureRandom().nextBytes(m);
            int[] w = noisy(dk, encaps(ek, m)[1]);
            int[] mu = decompress(decode(m, 1), 1);
            for (int i = 0; i < N; i++) {
                int err = ((w[i] - mu[i]) % Q + Q + Q / 2) % Q - Q / 2;
                worst = Math.max(worst, Math.abs(err));
            }
        }
        IO.println("largest noise in 1000 runs: " + worst
                + " (decoding fails above 832)");
    }

    static final String D26 =
            "662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb";
    static final String Z26 =
            "c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05";
    static final String EK26 =                         // SHA-256 of the expected ek
            "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165";
    static final String DK26 =                         // SHA-256 of the expected dk
            "c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a";
}
