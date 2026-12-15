package com.crypto.ch6;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import org.bouncycastle.crypto.threshold.ShamirSecretSplitter;
import org.bouncycastle.crypto.threshold.ShamirSecretSplitter.Algorithm;
import org.bouncycastle.crypto.threshold.ShamirSplitSecret;
import org.bouncycastle.crypto.threshold.ShamirSplitSecretShare;

/** Shamir's secret sharing with Bouncy Castle, byte by byte in GF(2^8). */
public class BcShamir {
    /** A holder keeps the share number x together with the share bytes. */
    static ShamirSplitSecretShare share(int x, byte[] y) {
        return new ShamirSplitSecretShare(y, x);
    }

    static byte[] recover(ShamirSplitSecretShare... shares) throws Exception {
        return ShamirSplitSecret.getInstance(Algorithm.AES, shares).getSecret();
    }

    static void main() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] key = new byte[32];
        random.nextBytes(key);
        byte[] check = MessageDigest.getInstance("SHA-256").digest(key);

        ShamirSecretSplitter splitter =
            ShamirSecretSplitter.getInstance(Algorithm.AES, key.length, random);
        ShamirSplitSecretShare[] shares =
            splitter.resplit(key, 3, 5).getSecretShares(); // 3 of 5

        // what each holder stores: x and the encoded share
        byte[][] y = new byte[5][];
        for (int i = 0; i < 5; i++) {
            y[i] = shares[i].getEncoded();
        }
        IO.println("share 1      : " + HexFormat.of().formatHex(y[0]));
        IO.println("share length : " + y[0].length + " bytes");

        byte[] got = recover(share(2, y[1]), share(4, y[3]), share(5, y[4]));
        IO.println("shares 2,4,5 : " + Arrays.equals(key, got));
        got = recover(share(1, y[0]), share(3, y[2]), share(5, y[4]));
        IO.println("shares 1,3,5 : " + Arrays.equals(key, got));
        got = recover(share(2, y[1]), share(4, y[3]));
        IO.println("shares 2,4   : " + Arrays.equals(key, got));

        y[3][0] ^= 1; // a damaged share gives a wrong key, with no error
        got = recover(share(2, y[1]), share(4, y[3]), share(5, y[4]));
        byte[] gotCheck = MessageDigest.getInstance("SHA-256").digest(got);
        IO.println("damaged      : check value matches = "
            + MessageDigest.isEqual(check, gotCheck));
    }
}
