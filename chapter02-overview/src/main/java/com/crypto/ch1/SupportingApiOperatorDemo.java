package com.crypto.ch1;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.bc.BcDigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.encoders.Hex;

public class SupportingApiOperatorDemo {
    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        byte[] payload = "Enterprise Security Manual".getBytes(StandardCharsets.UTF_8);
        AlgorithmIdentifier sha256Id = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);

        // 1. JCA/JCE-backed Operator (.jcajce package)
        DigestCalculatorProvider jcaProv = new JcaDigestCalculatorProviderBuilder()
                .setProvider("BC")
                .build();
        IO.println("JCA Operator SHA-256 : " + hashWithOperator(jcaProv.get(sha256Id), payload));

        // 2. Lightweight Core-backed Operator (.bc package)
        DigestCalculatorProvider bcProv = new BcDigestCalculatorProvider();
        IO.println("Core Operator SHA-256: " + hashWithOperator(bcProv.get(sha256Id), payload));
    }

    private static String hashWithOperator(DigestCalculator calc, byte[] data) throws Exception {
        try (OutputStream os = calc.getOutputStream()) {
            os.write(data);
        }
        return Hex.toHexString(calc.getDigest());
    }
}
