package com.crypto.ch7;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import org.bouncycastle.crypto.params.LMOtsParameters;
import org.bouncycastle.crypto.params.LMSigParameters;
import org.bouncycastle.jcajce.interfaces.LMSPrivateKey;
import org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** LMS: Bouncy Castle signs and counts the one-time keys, the JDK verifies. */
class LmsSignature {
    static byte[] sign(PrivateKey key, String text) throws Exception {
        Signature signer = Signature.getInstance("LMS", "BC");
        signer.initSign(key);
        signer.update(text.getBytes(StandardCharsets.UTF_8));
        return signer.sign();
    }

    static boolean jdkVerify(PublicKey key, String text, byte[] sig)
            throws Exception {
        Signature verifier = Signature.getInstance("HSS/LMS");   // SUN, Java 21+
        verifier.initVerify(key);
        verifier.update(text.getBytes(StandardCharsets.UTF_8));
        return verifier.verify(sig);
    }

    static int leaf(byte[] hssSig) {                  // q follows the 4-byte Nspk
        return ((hssSig[4] & 0xff) << 24) | ((hssSig[5] & 0xff) << 16)
            | ((hssSig[6] & 0xff) << 8) | (hssSig[7] & 0xff);
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator generator = KeyPairGenerator.getInstance("LMS", "BC");
        generator.initialize(new LMSKeyGenParameterSpec(        // 2^5 = 32 leaves
            LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4));
        KeyPair pair = generator.generateKeyPair();
        LMSPrivateKey priv = (LMSPrivateKey) pair.getPrivate();
        PublicKey jdkPublic = KeyFactory.getInstance("HSS/LMS")
            .generatePublic(new X509EncodedKeySpec(pair.getPublic().getEncoded()));
        IO.println("Public key: " + pair.getPublic().getEncoded().length
            + " bytes, signatures left: " + priv.getUsagesRemaining());

        byte[] backup = priv.getEncoded();                  // a copy of the state
        byte[] first = sign(priv, "firmware 1.0");
        IO.println("Signature: " + first.length + " bytes, leaf "
            + leaf(first) + ", left: " + priv.getUsagesRemaining());
        IO.println("JDK verifies: "
            + jdkVerify(jdkPublic, "firmware 1.0", first)
            + ", other text: " + jdkVerify(jdkPublic, "firmware 6.6", first));

        PrivateKey restored = KeyFactory.getInstance("LMS", "BC")
            .generatePrivate(new PKCS8EncodedKeySpec(backup));
        byte[] again = sign(restored, "firmware 6.6");
        IO.println("Restored copy signs with leaf " + leaf(again)
            + ", one-time key used twice: " + (leaf(again) == leaf(first)));

        int count = 1;
        try {
            while (true) {
                sign(priv, "update " + count);
                count++;
            }
        } catch (Exception e) {
            IO.println("Signatures made: " + count + ", then "
                + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }
}
