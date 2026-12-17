package com.crypto.ch7;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Composite ML-DSA-65 + Ed25519 (RFC 10073), checked one component at a time. */
class CompositeSignature {
    static final String NAME = "MLDSA65-Ed25519-SHA512";
    static final byte[] PREFIX = ascii("CompositeAlgorithmSignatures2025");
    static final byte[] LABEL = ascii("COMPSIG-MLDSA65-Ed25519-SHA512");

    static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    static boolean verify(String alg, String provider, PublicKey key, byte[] ctx,
            byte[] data, byte[] sig) throws Exception {
        Signature v = Signature.getInstance(alg, provider);
        if (ctx != null) v.setParameter(new ContextParameterSpec(ctx));
        v.initVerify(key);
        v.update(data);
        return v.verify(sig);
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair pair = KeyPairGenerator.getInstance(NAME, "BC").generateKeyPair();
        byte[] message = ascii("Release 2.0 of the firmware");

        Signature signer = Signature.getInstance(NAME, "BC");
        signer.initSign(pair.getPrivate());
        signer.update(message);
        byte[] sig = signer.sign();
        SubjectPublicKeyInfo info =
            SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded());
        IO.println("OID " + info.getAlgorithm().getAlgorithm()
            + ", public key " + info.getPublicKeyData().getBytes().length
            + " bytes, signature " + sig.length + " bytes");
        IO.println("Composite verifies: "
            + verify(NAME, "BC", pair.getPublic(), null, message, sig));

        // By hand: M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)
        ByteArrayOutputStream m = new ByteArrayOutputStream();
        m.write(PREFIX);
        m.write(LABEL);
        m.write(0);                                           // empty context
        m.write(MessageDigest.getInstance("SHA-512").digest(message));
        byte[] mPrime = m.toByteArray();
        byte[] mldsaSig = Arrays.copyOfRange(sig, 0, 3309);
        byte[] edSig = Arrays.copyOfRange(sig, 3309, sig.length);
        List<PublicKey> keys =
            ((CompositePublicKey) pair.getPublic()).getPublicKeys();
        PublicKey edKey = KeyFactory.getInstance("Ed25519")          // JDK key
            .generatePublic(new X509EncodedKeySpec(keys.get(1).getEncoded()));

        IO.println("Ed25519 part over M' (JDK): "
            + verify("Ed25519", "SunEC", edKey, null, mPrime, edSig));
        IO.println("ML-DSA part over M', label as context: "
            + verify("ML-DSA", "BC", keys.get(0), LABEL, mPrime, mldsaSig));
        IO.println("ML-DSA part alone, over the message: "
            + verify("ML-DSA", "BC", keys.get(0), null, message, mldsaSig));

        byte[] forged = sig.clone();
        Arrays.fill(forged, 3309, forged.length, (byte) 0);   // break Ed25519 only
        IO.println("Composite with a broken Ed25519 part: "
            + verify(NAME, "BC", pair.getPublic(), null, message, forged));
    }
}
