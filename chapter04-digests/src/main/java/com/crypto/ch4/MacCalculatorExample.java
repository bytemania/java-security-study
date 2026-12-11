package com.crypto.ch4;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.DefaultMacAlgorithmIdentifierFinder;
import org.bouncycastle.operator.GenericKey;
import org.bouncycastle.operator.MacCalculator;

/** A MacCalculator that wraps a JCA Mac and is identified by its AlgorithmIdentifier. */
public class MacCalculatorExample {
    static void main() throws Exception {
        byte[] key = HexFormat.of().parseHex(
                "2ccd85dfc8d18cb5d84fef4b198554699fece6e8692c9147b0da983f5b7bd413");
        AlgorithmIdentifier algorithm = new DefaultMacAlgorithmIdentifierFinder().find("HMACSHA256");
        IO.println("algorithm OID: " + algorithm.getAlgorithm());

        MacCalculator calculator = new JcaMacCalculator(algorithm, "HmacSHA256", key);
        try (OutputStream out = calculator.getOutputStream()) {
            out.write("Hello World!".getBytes(StandardCharsets.UTF_8));
        }
        IO.println("MAC          : " + HexFormat.of().formatHex(calculator.getMac()));
    }

    /** Everything written to the stream is MACed; getMac() returns the result. */
    static class JcaMacCalculator implements MacCalculator {
        private final AlgorithmIdentifier algorithm;
        private final byte[] key;
        private final Mac mac;

        JcaMacCalculator(AlgorithmIdentifier algorithm, String jcaName, byte[] key) throws Exception {
            this.algorithm = algorithm;
            this.key = key;
            this.mac = Mac.getInstance(jcaName);
            this.mac.init(new SecretKeySpec(key, jcaName));
        }

        @Override public AlgorithmIdentifier getAlgorithmIdentifier() { return algorithm; }

        @Override public GenericKey getKey() { return new GenericKey(algorithm, key); }

        @Override public OutputStream getOutputStream() {
            return new OutputStream() {
                @Override public void write(int b) { mac.update((byte) b); }
                @Override public void write(byte[] b, int off, int len) { mac.update(b, off, len); }
            };
        }

        @Override public byte[] getMac() { return mac.doFinal(); }
    }
}
