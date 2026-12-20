package com.crypto.ch9;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.KEM;

/** The example certificates of RFC 9881 (ML-DSA) and RFC 9935 (ML-KEM), JDK only. */
class RfcExampleCertificates {
    // RFC 9881 C.1.2.1 and RFC 9935 C.1.2.1: private keys in seed form
    static final String ML_DSA_65_SEED =
        "MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    static final String ML_KEM_768_SEED =
        "MFQCAQAwCwYJYIZIAWUDBAQCBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
        + "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

    static X509Certificate read(Path file) throws Exception {
        try (InputStream in = Files.newInputStream(file)) {
            return (X509Certificate)
                CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    static final String[] USAGES = {"digitalSignature", "nonRepudiation",
        "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign",
        "cRLSign", "encipherOnly", "decipherOnly"};

    static void show(String label, X509Certificate c) throws Exception {
        StringBuilder usages = new StringBuilder();
        boolean[] ku = c.getKeyUsage();
        for (int i = 0; i < ku.length; i++) {
            usages.append(ku[i] ? USAGES[i] + " " : "");
        }
        IO.println(label + " certificate: "
            + c.getEncoded().length + " bytes");
        IO.println("  public key: " + c.getPublicKey().getAlgorithm()
            + ", " + c.getPublicKey().getEncoded().length + "-byte SPKI");
        IO.println("  signature : " + c.getSigAlgName() + " ("
            + c.getSigAlgOID() + "), " + c.getSignature().length + " bytes");
        IO.println("  key usage : " + usages.toString().trim());
    }

    static void main(String[] args) throws Exception {
        // the PEM blocks of Appendix C.3 of each RFC, saved to two files
        X509Certificate dsa = read(Path.of(args[0], "rfc9881-ml-dsa-65.pem"));
        X509Certificate kem = read(Path.of(args[0], "rfc9935-ml-kem-768.pem"));
        show("RFC 9881", dsa);
        show("RFC 9935", kem);

        // the ML-DSA-65 certificate is self-signed, and its key signed the other
        dsa.verify(dsa.getPublicKey());
        kem.verify(dsa.getPublicKey());
        IO.println("signatures verify with the JDK: true");

        // the private key in seed form matches the public key in the certificate
        PrivateKey dsaKey = KeyFactory.getInstance("ML-DSA").generatePrivate(
            new PKCS8EncodedKeySpec(Base64.getDecoder().decode(ML_DSA_65_SEED)));
        Signature sig = Signature.getInstance("ML-DSA");
        sig.initSign(dsaKey);
        byte[] msg = "checked against RFC 9881".getBytes(StandardCharsets.UTF_8);
        sig.update(msg);
        byte[] s = sig.sign();
        sig.initVerify(dsa);
        sig.update(msg);
        IO.println("RFC seed key signs for the certificate: "
            + sig.verify(s));

        // encapsulate to the certificate, decapsulate with the RFC seed key
        PrivateKey kemKey = KeyFactory.getInstance("ML-KEM").generatePrivate(
            new PKCS8EncodedKeySpec(Base64.getDecoder().decode(ML_KEM_768_SEED)));
        KEM mlKem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated enc =
            mlKem.newEncapsulator(kem.getPublicKey()).encapsulate();
        byte[] sender = enc.key().getEncoded();
        byte[] receiver = mlKem.newDecapsulator(kemKey)
            .decapsulate(enc.encapsulation()).getEncoded();
        IO.println("RFC seed key decapsulates for the certificate: "
            + Arrays.equals(sender, receiver));
    }
}
