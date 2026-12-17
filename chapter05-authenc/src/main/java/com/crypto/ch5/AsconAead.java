package com.crypto.ch5;

import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Ascon-AEAD128 (SP 800-232) by hand, compared with Bouncy Castle and a KAT. */
public class AsconAead {
    static final long[] CONST = {0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        0x78, 0x69, 0x5a, 0x4b};

    /** Ascon-p[rounds]: constant, 5-bit S-box on 64 columns, linear layer. */
    static void permute(long[] s, int rounds) {
        for (int r = 12 - rounds; r < 12; r++) {
            s[2] ^= CONST[r];
            s[0] ^= s[4]; s[4] ^= s[3]; s[2] ^= s[1];
            long t0 = ~s[0] & s[1], t1 = ~s[1] & s[2], t2 = ~s[2] & s[3],
                t3 = ~s[3] & s[4], t4 = ~s[4] & s[0];
            s[0] ^= t1; s[1] ^= t2; s[2] ^= t3; s[3] ^= t4; s[4] ^= t0;
            s[1] ^= s[0]; s[0] ^= s[4]; s[3] ^= s[2]; s[2] = ~s[2];
            s[0] ^= Long.rotateRight(s[0], 19) ^ Long.rotateRight(s[0], 28);
            s[1] ^= Long.rotateRight(s[1], 61) ^ Long.rotateRight(s[1], 39);
            s[2] ^= Long.rotateRight(s[2], 1) ^ Long.rotateRight(s[2], 6);
            s[3] ^= Long.rotateRight(s[3], 10) ^ Long.rotateRight(s[3], 17);
            s[4] ^= Long.rotateRight(s[4], 7) ^ Long.rotateRight(s[4], 41);
        }
    }

    static long load(byte[] b, int off, int len) {        // little-endian, partial
        long v = 0;
        for (int i = 0; i < len; i++) v |= (b[off + i] & 0xffL) << (8 * i);
        return v;
    }

    static void store(long v, byte[] b, int off, int len) {
        for (int i = 0; i < len; i++) b[off + i] = (byte) (v >>> (8 * i));
    }

    /** Ascon-AEAD128 encryption: returns ciphertext || 16-byte tag. */
    static byte[] encrypt(byte[] key, byte[] nonce, byte[] ad, byte[] pt) {
        long k0 = load(key, 0, 8), k1 = load(key, 8, 8);
        long[] s = {0x00001000808c0001L, k0, k1,                 // IV || K || N
            load(nonce, 0, 8), load(nonce, 8, 8)};
        permute(s, 12);
        s[3] ^= k0;
        s[4] ^= k1;
        if (ad.length > 0) {                                 // absorb 16-byte blocks
            for (int i = 0; i <= ad.length; i += 16) {
                absorb(s, ad, i, Math.min(16, ad.length - i));
                permute(s, 8);
            }
        }
        s[4] ^= 0x8000000000000000L;                          // domain separation
        byte[] out = new byte[pt.length + 16];
        for (int i = 0; i <= pt.length; i += 16) {             // ciphertext = rate
            int len = Math.min(16, pt.length - i);
            absorb(s, pt, i, len);
            store(s[0], out, i, Math.min(8, len));
            if (len > 8) store(s[1], out, i + 8, len - 8);
            if (len == 16) permute(s, 8);
        }
        s[2] ^= k0;                                           // finalization
        s[3] ^= k1;
        permute(s, 12);
        store(s[3] ^ k0, out, pt.length, 8);
        store(s[4] ^ k1, out, pt.length + 8, 8);
        return out;
    }

    /** XORs a block of up to 16 bytes into S0, S1, then the padding bit 0x01. */
    static void absorb(long[] s, byte[] in, int off, int len) {
        s[0] ^= load(in, off, Math.min(8, len));
        if (len > 8) s[1] ^= load(in, off + 8, len - 8);
        if (len < 16) s[len / 8] ^= 0x01L << (8 * (len % 8));
    }

    static byte[] bc(int mode, byte[] key, byte[] nonce, byte[] ad, byte[] in)
            throws Exception {
        Cipher c = Cipher.getInstance("ASCON-AEAD128", "BC");
        c.init(mode, new SecretKeySpec(key, "ASCON-AEAD128"),
            new GCMParameterSpec(128, nonce));
        c.updateAAD(ad);
        return c.doFinal(in);
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        HexFormat hex = HexFormat.of().withUpperCase();
        // Ascon reference KAT for Ascon-AEAD128, Count = 673
        byte[] key = hex.parseHex("000102030405060708090A0B0C0D0E0F");
        byte[] nonce = hex.parseHex("101112131415161718191A1B1C1D1E1F");
        byte[] pt = hex.parseHex("202122232425262728292A2B2C2D2E2F30313233");
        byte[] ad = hex.parseHex("303132333435363738393A3B");
        String kat = "B83A1C62AD05C670D6E9220E0DD9BE46E43D8D6C"
            + "20647AF25E726FA1CD4C1340434CC824";

        byte[] mine = encrypt(key, nonce, ad, pt);
        byte[] lib = bc(Cipher.ENCRYPT_MODE, key, nonce, ad, pt);
        IO.println("By hand = KAT: " + hex.formatHex(mine).equals(kat)
            + ", BC = KAT: " + hex.formatHex(lib).equals(kat));
        IO.println("Ciphertext " + pt.length + " bytes + tag 16 bytes = "
            + lib.length + " bytes");

        byte[] forged = lib.clone();
        forged[0] ^= 1;
        try {
            bc(Cipher.DECRYPT_MODE, key, nonce, ad, forged);
        } catch (AEADBadTagException e) {
            IO.println("One bit flipped: " + e.getClass().getSimpleName());
        }

        // Nonce reuse: the first block leaks the XOR, later blocks diverge
        byte[] p1 = "pay 100 EUR to Alice, ref 12345"
            .getBytes(StandardCharsets.UTF_8);
        byte[] p2 = "pay 900 EUR to Bobby, ref 12345"
            .getBytes(StandardCharsets.UTF_8);
        byte[] c1 = encrypt(key, nonce, ad, p1), c2 = encrypt(key, nonce, ad, p2);
        for (int block = 0; block < 2; block++) {
            int same = 0;
            for (int i = 16 * block; i < 16 * block + 15; i++) {
                if ((c1[i] ^ c2[i]) == (p1[i] ^ p2[i])) same++;
            }
            IO.println("Same nonce, block " + block
                + ": C1 xor C2 = P1 xor P2 in " + same + " of 15 bytes");
        }
        IO.println("Same text, same nonce, same output: "
            + Arrays.equals(c1, encrypt(key, nonce, ad, p1)));
    }
}
