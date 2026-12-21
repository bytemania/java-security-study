package com.crypto.ch12;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

/** The size of a PKCS#10 request for classical and post-quantum signatures. */
class PqCsrSizes {

    static final Provider BC = new BouncyCastleProvider();

    static void csr(String label, String keyAlg, String sigAlg, Provider p)
            throws Exception {
        KeyPairGenerator kpg = p == null ? KeyPairGenerator.getInstance(keyAlg)
            : KeyPairGenerator.getInstance(keyAlg, p);
        if (keyAlg.equals("EC")) {
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
        } else if (keyAlg.equals("RSA")) {
            kpg.initialize(
                new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4));
        }
        KeyPair kp = kpg.generateKeyPair();
        JcaContentSignerBuilder signer = new JcaContentSignerBuilder(sigAlg);
        JcaContentVerifierProviderBuilder verifier =
            new JcaContentVerifierProviderBuilder();
        if (p != null) {
            signer.setProvider(p);
            verifier.setProvider(p);
        }
        PKCS10CertificationRequest req = new JcaPKCS10CertificationRequestBuilder(
                new X500Name("CN=Alice,O=Example"), kp.getPublic())
            .build(signer.build(kp.getPrivate()));
        boolean ok = req.isSignatureValid(
            verifier.build(req.getSubjectPublicKeyInfo()));
        IO.println("%-26s %6d %6d %6d  %b".formatted(label,
            req.getSubjectPublicKeyInfo().getEncoded().length,
            req.getSignature().length, req.getEncoded().length, ok));
    }

    static void main() throws Exception {
        Security.addProvider(BC);
        IO.println("PKCS#10 for CN=Alice,O=Example, sizes in bytes");
        IO.println("%-26s %6s %6s %6s  %s".formatted("signature", "key", "sig",
            "total", "valid"));
        csr("ECDSA P-256", "EC", "SHA256withECDSA", null);
        csr("Ed25519", "Ed25519", "Ed25519", null);
        csr("RSA-3072", "RSA", "SHA256withRSA", null);
        csr("ML-DSA-44", "ML-DSA-44", "ML-DSA-44", null);
        csr("ML-DSA-65", "ML-DSA-65", "ML-DSA-65", null);
        csr("ML-DSA-87", "ML-DSA-87", "ML-DSA-87", null);
        csr("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128S", "SLH-DSA-SHA2-128S", BC);
        csr("SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128F", "SLH-DSA-SHA2-128F", BC);
        csr("ML-DSA-65 + ECDSA P-256", "MLDSA65-ECDSA-P256-SHA512",
            "MLDSA65-ECDSA-P256-SHA512", BC);
    }
}
