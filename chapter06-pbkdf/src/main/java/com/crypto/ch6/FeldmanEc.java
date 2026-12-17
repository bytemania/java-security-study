package com.crypto.ch6;

import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.spec.ECParameterSpec;
import org.bouncycastle.math.ec.ECPoint;

/** Feldman's commitments on the curve P-256: C_j = a_j G, checked with points. */
class FeldmanEc {
    static final ECParameterSpec CURVE =
            ECNamedCurveTable.getParameterSpec("secp256r1");
    static final ECPoint G = CURVE.getG();
    static final BigInteger N = CURVE.getN();               // prime order of G

    static void main() {
        SecureRandom random = new SecureRandom();
        int t = 3, n = 5;
        BigInteger[] a = new BigInteger[t];                  // a[0] is the secret
        ECPoint[] c = new ECPoint[t];
        for (int j = 0; j < t; j++) {
            a[j] = new BigInteger(N.bitLength() + 64, random).mod(N);
            c[j] = G.multiply(a[j]).normalize();             // commitment C_j = a_j G
        }

        int valid = 0;
        BigInteger share4 = null;
        for (int i = 1; i <= n; i++) {
            BigInteger share = BigInteger.ZERO;              // f(i) mod N, Horner
            for (int j = t - 1; j >= 0; j--) {
                share = share.multiply(BigInteger.valueOf(i)).add(a[j]).mod(N);
            }
            valid += verify(i, share, c) ? 1 : 0;
            if (i == 4) share4 = share;
        }
        IO.println("shares %d bytes, commitments %d x %d bytes".formatted(
                (N.bitLength() + 7) / 8, t, c[0].getEncoded(true).length));
        IO.println("shares that verify: " + valid + " of " + n);
        IO.println("share 4 plus one verifies: "
                + verify(4, share4.add(BigInteger.ONE).mod(N), c));
    }

    /** Holder i checks s_i G = C_0 + i C_1 + i^2 C_2 + ... */
    static boolean verify(int i, BigInteger s, ECPoint[] c) {
        ECPoint expected = G.getCurve().getInfinity();
        BigInteger power = BigInteger.ONE;                   // i^j mod N
        for (ECPoint cj : c) {
            expected = expected.add(cj.multiply(power));
            power = power.multiply(BigInteger.valueOf(i)).mod(N);
        }
        return G.multiply(s).equals(expected);
    }
}
