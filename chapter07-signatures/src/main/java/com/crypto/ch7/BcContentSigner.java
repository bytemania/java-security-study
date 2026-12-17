package com.crypto.ch7;

import java.io.OutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.ContentVerifier;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

/** The Bouncy Castle operator interfaces, and deterministic ECDSA (RFC 6979). */
class BcContentSigner {
    static byte[] sign(ContentSigner signer, byte[] data) throws Exception {
        try (OutputStream out = signer.getOutputStream()) {
            out.write(data);
        }
        return signer.getSignature();
    }

    static boolean verify(ContentVerifier verifier, byte[] data, byte[] sig)
            throws Exception {
        try (OutputStream out = verifier.getOutputStream()) {
            out.write(data);
        }
        return verifier.verify(sig);
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "BC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        byte[] data = "hello".getBytes();

        JcaContentSignerBuilder builder =
            new JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC");
        ContentSigner signer = builder.build(pair.getPrivate());
        byte[] sig = sign(signer, data);
        IO.println("algorithm id   : "
            + signer.getAlgorithmIdentifier().getAlgorithm());

        // the verifier is chosen from the algorithm identifier of the signature
        ContentVerifierProvider provider = new JcaContentVerifierProviderBuilder()
            .setProvider("BC").build(pair.getPublic());
        IO.println("verified       : "
            + verify(provider.get(signer.getAlgorithmIdentifier()), data, sig));

        // deterministic ECDSA (RFC 6979) is ordinary ECDSA to a verifier
        Signature ecddsa = Signature.getInstance("SHA256withECDDSA", "BC");
        byte[][] det = new byte[2][];
        for (int i = 0; i < 2; i++) {
            ecddsa.initSign(pair.getPrivate());
            ecddsa.update(data);
            det[i] = ecddsa.sign();
        }
        IO.println("ECDDSA twice   : same = "
            + Arrays.equals(det[0], det[1]));
        IO.println("ECDDSA verified: "
            + verify(provider.get(signer.getAlgorithmIdentifier()), data, det[0]));
    }
}
