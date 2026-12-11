package com.crypto.ch4;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.HexFormat;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/** A digest chosen by its ASN.1 AlgorithmIdentifier, fed through an OutputStream. */
public class CalculatorExample {
    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        AlgorithmIdentifier algorithm = new DefaultDigestAlgorithmIdentifierFinder().find("SHA-256");
        IO.println("algorithm OID: " + algorithm.getAlgorithm());

        DigestCalculatorProvider provider = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        DigestCalculator calculator = provider.get(algorithm);

        try (OutputStream out = calculator.getOutputStream()) {
            out.write("Hello World!".getBytes(StandardCharsets.UTF_8));
        }
        IO.println("digest       : " + HexFormat.of().formatHex(calculator.getDigest()));
    }
}
