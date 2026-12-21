package com.crypto.ch11;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/** The size of CRLs and OCSP responses for each signature algorithm. */
class PqRevocationSizes {

    static final Provider BC = new BouncyCastleProvider();
    static final Instant NOW = Instant.now();
    static final X500Name CA = new X500Name("C=PT,O=Crypto Notes,CN=Notes CA");

    static void main() throws Exception {
        Security.addProvider(BC);       // last: the JDK verifies what it can
        String[] algs = {"SHA256withECDSA", "Ed25519", "SHA256withRSA",
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128S",
            "MLDSA65-ECDSA-P256-SHA512"};
        DigestCalculator sha1 = new JcaDigestCalculatorProviderBuilder().build()
            .get(CertificateID.HASH_SHA1);
        IO.println("%-25s %5s %6s %10s %6s %10s  %s".formatted("algorithm",
            "sig", "CRL", "1000 revs", "OCSP", "OCSP+cert", "JDK verifies CRL"));
        for (String alg : algs) {
            KeyPair ca = keys(alg), responder = keys(alg);
            ContentSigner caSigner = signer(alg, ca);

            // an empty CRL, and one with 1,000 entries of 16-byte serials
            X509v2CRLBuilder empty = crl();
            X509v2CRLBuilder full = crl();
            for (int i = 0; i < 1000; i++) {
                full.addCRLEntry(new BigInteger(127, new SecureRandom())
                    .setBit(126), Date.from(NOW), CRLReason.keyCompromise);
            }
            byte[] emptyCrl = empty.build(caSigner).getEncoded();
            int fullCrl = full.build(signer(alg, ca)).getEncoded().length;

            // one status, signed by the CA, then by a responder with its cert
            X509v3CertificateBuilder rb = new JcaX509v3CertificateBuilder(CA,
                BigInteger.TWO, Date.from(NOW), Date.from(NOW.plus(Duration
                    .ofDays(30))), new X500Name("CN=OCSP"), responder.getPublic());
            X509CertificateHolder rCert = rb.build(signer(alg, ca));
            CertificateID id = new CertificateID(sha1, rCert, BigInteger.TEN);
            int ocsp = ocsp(id, ca, signer(alg, ca), null);
            int ocspCert = ocsp(id, responder, signer(alg, responder), rCert);

            X509CRL c = (X509CRL) CertificateFactory.getInstance("X.509")
                .generateCRL(new ByteArrayInputStream(emptyCrl));
            IO.println("%-25s %5d %6d %,10d %6d %,10d  %s".formatted(alg,
                rCert.getSignature().length, emptyCrl.length, fullCrl, ocsp,
                ocspCert, jdkVerify(c, ca.getPublic())));
        }
    }

    /** Tries the JDK's providers first, and Bouncy Castle only after them. */
    static String jdkVerify(X509CRL crl, PublicKey key) throws Exception {
        for (Provider p : Security.getProviders()) {
            if (p == BC) {
                continue;
            }
            try {
                PublicKey k = KeyFactory.getInstance(key.getAlgorithm(), p)
                    .generatePublic(new X509EncodedKeySpec(key.getEncoded()));
                crl.verify(k, p);
                return "yes, " + p.getName();
            } catch (GeneralSecurityException e) {
                // this provider does not have the key type or the algorithm
            }
        }
        crl.verify(key, BC);
        return "no, BC does";
    }

    static X509v2CRLBuilder crl() {
        X509v2CRLBuilder b = new X509v2CRLBuilder(CA, Date.from(NOW));
        b.setNextUpdate(Date.from(NOW.plus(Duration.ofDays(7))));
        return b;
    }

    /** The size of a successful OCSP response with one good status. */
    static int ocsp(CertificateID id, KeyPair signerKeys, ContentSigner signer,
            X509CertificateHolder cert) throws Exception {
        BasicOCSPRespBuilder b = new BasicOCSPRespBuilder(
            SubjectPublicKeyInfo.getInstance(signerKeys.getPublic().getEncoded()),
            new JcaDigestCalculatorProviderBuilder().build()
                .get(CertificateID.HASH_SHA1));
        b.addResponse(id, CertificateStatus.GOOD, Date.from(NOW),
            Date.from(NOW.plus(Duration.ofDays(4))));
        return new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL,
            b.build(signer, cert == null ? null
                : new X509CertificateHolder[] {cert}, Date.from(NOW)))
            .getEncoded().length;
    }

    static ContentSigner signer(String alg, KeyPair keys) throws Exception {
        return new JcaContentSignerBuilder(alg).setProvider(BC)
            .build(keys.getPrivate());
    }

    static KeyPair keys(String alg) throws Exception {
        KeyPairGenerator g;
        switch (alg) {
            case "SHA256withECDSA" -> {
                g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp256r1"));
            }
            case "SHA256withRSA" -> {
                g = KeyPairGenerator.getInstance("RSA");
                g.initialize(3072);
            }
            case "Ed25519" -> g = KeyPairGenerator.getInstance(alg);
            default -> g = KeyPairGenerator.getInstance(alg, BC);
        }
        return g.generateKeyPair();
    }
}
