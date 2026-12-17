package com.crypto.ch7;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** National signature standards from Bouncy Castle: SM2, GOST and DSTU 4145. */
class Regional {
    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        String[][] tests = {
            // signature algorithm, key algorithm, curve
            {"SM3withSM2", "EC", "sm2p256v1"},
            {"GOST3411-2012-256withECGOST3410-2012-256",
                "ECGOST3410-2012", "Tc26-Gost-3410-12-256-paramSetA"},
            {"DSTU4145", "DSTU4145", "1.2.804.2.1.1.1.1.3.1.1.2.0"},
        };
        byte[] data = "hello".getBytes();
        for (String[] t : tests) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(t[1], "BC");
            generator.initialize(new ECGenParameterSpec(t[2]));
            KeyPair pair = generator.generateKeyPair();

            Signature signer = Signature.getInstance(t[0], "BC");
            signer.initSign(pair.getPrivate());
            signer.update(data);
            byte[] sig = signer.sign();
            signer.initVerify(pair.getPublic());
            signer.update(data);
            IO.println("%-41s %3d bytes, valid %b".formatted(
                t[0], sig.length, signer.verify(sig)));
        }
    }
}
