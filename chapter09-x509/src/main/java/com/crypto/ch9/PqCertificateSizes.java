package com.crypto.ch9;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** The same CA certificate with classical, post-quantum and composite keys. */
class PqCertificateSizes {
    static final Provider BC = new BouncyCastleProvider();

    static KeyPair keys(String alg) throws Exception {
        switch (alg) {
            case "SHA256withECDSA": {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp256r1"));
                return g.generateKeyPair();
            }
            case "SHA256withRSA": {
                KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
                g.initialize(3072);
                return g.generateKeyPair();
            }
            case "Ed25519":
                return KeyPairGenerator.getInstance(alg).generateKeyPair();
            default:      // post-quantum and composite keys from Bouncy Castle
                return KeyPairGenerator.getInstance(alg, BC).generateKeyPair();
        }
    }

    /** Tries every provider except Bouncy Castle; null if none can verify. */
    static String jdkVerify(X509Certificate cert) throws Exception {
        for (Provider p : Security.getProviders()) {
            if (p == BC) {
                continue;
            }
            try {
                cert.verify(cert.getPublicKey(), p);
                return "JDK " + p.getName();
            } catch (NoSuchAlgorithmException | InvalidKeyException e) {
                // this provider does not have the algorithm or the key type
            }
        }
        return null;
    }

    static void main() throws Exception {
        Security.addProvider(BC);   // the composite generators look BC up by name
        String[] algs = {"Ed25519", "SHA256withECDSA", "SHA256withRSA",
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
            "SLH-DSA-SHA2-128S", "SLH-DSA-SHA2-128F",
            "MLDSA44-Ed25519-SHA512", "MLDSA65-ECDSA-P256-SHA512"};
        X500Name name = new X500Name("C=PT,O=Crypto Notes,CN=Size Test CA");
        IO.println("%-26s %6s %6s %6s %7s  %s".formatted(
            "algorithm", "key", "sig", "cert", "2 certs", "verified by"));
        for (String alg : algs) {
            KeyPair pair = keys(alg);
            Instant now = Instant.now();
            X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name,
                new BigInteger(159, new SecureRandom()), Date.from(now),
                Date.from(now.plus(Duration.ofDays(365))), name, pair.getPublic());
            b.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
            b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
            JcaX509ExtensionUtils utils = new JcaX509ExtensionUtils();
            b.addExtension(Extension.subjectKeyIdentifier, false,
                utils.createSubjectKeyIdentifier(pair.getPublic()));
            X509Certificate cert = new JcaX509CertificateConverter().getCertificate(
                b.build(new JcaContentSignerBuilder(alg).setProvider(BC)
                    .build(pair.getPrivate())));

            // a JDK provider verifies what it supports; Bouncy Castle does the rest
            String verifier = jdkVerify(cert);
            if (verifier == null) {
                cert.verify(pair.getPublic(), BC);
                verifier = "BC (" + cert.getSigAlgOID() + ")";
            }
            int size = cert.getEncoded().length;
            IO.println("%-26s %6d %6d %6d %7d  %s".formatted(alg,
                pair.getPublic().getEncoded().length, cert.getSignature().length,
                size, 2 * size, verifier));
        }
    }
}
