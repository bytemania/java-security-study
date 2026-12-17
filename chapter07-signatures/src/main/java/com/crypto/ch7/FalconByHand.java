package com.crypto.ch7;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.util.Arrays;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Falcon-512 from Bouncy Castle, with the signature also checked by hand. */
class FalconByHand {
    static final int N = 512, Q = 12289;
    static final long BOUND = 34_034_726;       // floor(beta^2) for Falcon-512

    /** HashToPoint: SHAKE256(nonce || message), 16-bit samples below 5q. */
    static int[] hashToPoint(byte[] nonce, byte[] msg) {
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(nonce, 0, nonce.length);
        shake.update(msg, 0, msg.length);
        int[] c = new int[N];
        byte[] two = new byte[2];
        for (int i = 0; i < N; ) {
            shake.doOutput(two, 0, 2);
            int t = ((two[0] & 0xff) << 8) | (two[1] & 0xff);
            if (t < 5 * Q) c[i++] = t % Q;
        }
        return c;
    }

    /** Public key: a header byte, then 512 coefficients of 14 bits each. */
    static int[] decodeKey(byte[] pk) {
        int[] h = new int[N];
        for (int i = 0; i < N; i++) h[i] = bits(pk, 8 + 14 * i, 14);
        return h;
    }

    /** Signature: header, 40-byte nonce, then s2 compressed (sign, 7 bits, unary). */
    static int[] decompress(byte[] sig) {
        int[] s2 = new int[N];
        int pos = 41 * 8;
        for (int i = 0; i < N; i++) {
            int negative = bits(sig, pos++, 1);
            int value = bits(sig, pos, 7);
            pos += 7;
            while (bits(sig, pos++, 1) == 0) value += 128;
            s2[i] = negative == 1 ? -value : value;
        }
        return s2;
    }

    static int bits(byte[] data, int start, int count) {    // big-endian bit field
        int v = 0;
        for (int i = start; i < start + count; i++) {
            v = (v << 1) | ((data[i / 8] >> (7 - i % 8)) & 1);
        }
        return v;
    }

    /** Accepts if s1 = c - s2*h mod (q, x^512 + 1) and (s1, s2) is short. */
    static long norm(byte[] pk, byte[] msg, byte[] sig) {
        int[] h = decodeKey(pk), s2 = decompress(sig);
        int[] c = hashToPoint(Arrays.copyOfRange(sig, 1, 41), msg);
        long[] s2h = new long[N];
        for (int i = 0; i < N; i++) {
            for (int j = 0; j < N; j++) {
                long p = (long) s2[i] * h[j];
                if (i + j < N) s2h[i + j] += p;
                else s2h[i + j - N] -= p;                 // x^512 = -1
            }
        }
        long sum = 0;
        for (int i = 0; i < N; i++) {
            long s1 = Math.floorMod(c[i] - s2h[i], Q);
            if (s1 > Q / 2) s1 -= Q;                      // centre around zero
            sum += s1 * s1 + (long) s2[i] * s2[i];
        }
        return sum;
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair pair = KeyPairGenerator.getInstance("FALCON-512", "BC")
            .generateKeyPair();
        byte[] pk = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded())
            .getPublicKeyData().getOctets();
        byte[] msg = "firmware 1.0".getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance("FALCON-512", "BC");
        int min = Integer.MAX_VALUE, max = 0, total = 0, accepted = 0;
        byte[] sig = null;
        for (int i = 0; i < 1000; i++) {
            signer.initSign(pair.getPrivate());
            signer.update(msg);
            sig = signer.sign();
            min = Math.min(min, sig.length);
            max = Math.max(max, sig.length);
            total += sig.length;
            if (norm(pk, msg, sig) <= BOUND) accepted++;
        }
        signer.initVerify(pair.getPublic());
        signer.update(msg);
        IO.println("Public key " + pk.length + " bytes; 1000 signatures: "
            + min + " to " + max + " bytes, mean " + total / 1000);
        IO.println("BC verifies: " + signer.verify(sig)
            + ", accepted by hand: " + accepted + " of 1000");
        IO.println("Norm^2 of the last one: " + norm(pk, msg, sig)
            + ", bound " + BOUND);
        byte[] other = "firmware 6.6".getBytes(StandardCharsets.UTF_8);
        IO.println("Same signature, other message: norm^2 "
            + norm(pk, other, sig));
    }
}
