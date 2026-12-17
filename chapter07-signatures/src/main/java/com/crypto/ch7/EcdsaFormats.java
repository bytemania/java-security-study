package com.crypto.ch7;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.TreeMap;

/** ECDSA signatures in DER and in P1363 format, and the (r, n - s) twin. */
public class EcdsaFormats {
    static void main() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        byte[] data = "hello".getBytes();

        // DER: SEQUENCE { INTEGER r, INTEGER s }, length varies
        Signature der = Signature.getInstance("SHA256withECDSA");
        TreeMap<Integer, Integer> lengths = new TreeMap<>();
        for (int i = 0; i < 1000; i++) {
            der.initSign(pair.getPrivate());
            der.update(data);
            lengths.merge(der.sign().length, 1, Integer::sum);
        }
        IO.println("DER lengths   : " + lengths
            + " (length=count, 1000 signatures)");

        // P1363: r || s, each padded to the size of n
        Signature raw = Signature.getInstance("SHA256withECDSAinP1363Format");
        raw.initSign(pair.getPrivate());
        raw.update(data);
        byte[] sig = raw.sign();
        IO.println("P1363 length  : " + sig.length + " bytes");

        // (r, s) and (r, n - s) are both valid: ECDSA signatures are malleable
        BigInteger n = ((ECPublicKey) pair.getPublic()).getParams().getOrder();
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, 32, 64));
        byte[] twin = sig.clone();
        byte[] s2 = n.subtract(s).toByteArray();
        Arrays.fill(twin, 32, 64, (byte) 0);
        int len = Math.min(s2.length, 32);
        System.arraycopy(s2, s2.length - len, twin, 64 - len, len);
        raw.initVerify(pair.getPublic());
        raw.update(data);
        IO.println("original      : " + raw.verify(sig));
        raw.update(data);
        IO.println("(r, n - s)    : " + raw.verify(twin)
            + ", same bytes = " + Arrays.equals(sig, twin));
    }
}
