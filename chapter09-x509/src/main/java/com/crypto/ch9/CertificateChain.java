package com.crypto.ch9;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** A root CA, an intermediate CA and a TLS server certificate, checked with PKIX. */
class CertificateChain {
    static final String[] USAGES = {"digitalSignature", "nonRepudiation",
        "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign",
        "cRLSign", "encipherOnly", "decipherOnly"};

    static KeyPair ecKeys(String curve) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec(curve));
        return gen.generateKeyPair();
    }

    /** Builds and signs a version 3 certificate; issuer == null means self-signed. */
    static X509Certificate issue(String subject, PublicKey subjectKey,
            X509Certificate issuer, PrivateKey issuerKey, String sigAlg, int days,
            Extension... extensions) throws Exception {
        JcaX509ExtensionUtils utils = new JcaX509ExtensionUtils();
        X500Name subjectName = new X500Name(subject);
        X500Name issuerName = issuer == null ? subjectName
            : X500Name.getInstance(issuer.getSubjectX500Principal().getEncoded());
        PublicKey issuerPublic = issuer == null ? subjectKey : issuer.getPublicKey();
        Instant now = Instant.now();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(issuerName,
            new BigInteger(159, new SecureRandom()), Date.from(now.minusSeconds(60)),
            Date.from(now.plus(Duration.ofDays(days))), subjectName, subjectKey);
        // the key identifiers link each certificate to the key that signed it
        b.addExtension(Extension.subjectKeyIdentifier, false,
            utils.createSubjectKeyIdentifier(subjectKey));
        b.addExtension(Extension.authorityKeyIdentifier, false,
            utils.createAuthorityKeyIdentifier(issuerPublic));
        for (Extension e : extensions) {
            b.addExtension(e);
        }
        return new JcaX509CertificateConverter().getCertificate(
            b.build(new JcaContentSignerBuilder(sigAlg).build(issuerKey)));
    }

    static void show(String label, X509Certificate c) throws Exception {
        List<String> usages = new ArrayList<>();
        boolean[] ku = c.getKeyUsage();
        for (int i = 0; ku != null && i < ku.length; i++) {
            if (ku[i]) {
                usages.add(USAGES[i]);
            }
        }
        IO.println(label + ": " + c.getSubjectX500Principal().getName());
        IO.println("  CA, path length : " + (c.getBasicConstraints() >= 0)
            + ", " + c.getBasicConstraints());
        IO.println("  key usage       : " + usages);
        if (c.getExtendedKeyUsage() != null) {
            IO.println("  extended usage  : " + c.getExtendedKeyUsage());
        }
        if (c.getSubjectAlternativeNames() != null) {
            IO.println("  alternative name: "
                + c.getSubjectAlternativeNames());
        }
        IO.println("  critical        : " + c.getCriticalExtensionOIDs());
    }

    static void main() throws Exception {
        KeyPair rootKeys = ecKeys("secp384r1");
        KeyPair caKeys = ecKeys("secp256r1");
        KeyPair serverKeys = ecKeys("secp256r1");

        X509Certificate root = issue("C=PT,O=Crypto Notes,CN=Notes Root CA",
            rootKeys.getPublic(), null, rootKeys.getPrivate(), "SHA384withECDSA",
            20 * 365,
            new Extension(Extension.basicConstraints, true,
                new BasicConstraints(true).getEncoded()),
            new Extension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign).getEncoded()));
        X509Certificate ca = issue("C=PT,O=Crypto Notes,CN=Notes Issuing CA",
            caKeys.getPublic(), root, rootKeys.getPrivate(), "SHA384withECDSA",
            5 * 365,
            new Extension(Extension.basicConstraints, true,
                new BasicConstraints(0).getEncoded()),
            new Extension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign).getEncoded()));
        X509Certificate server = issue("C=PT,O=Crypto Notes,CN=www.example.com",
            serverKeys.getPublic(), ca, caKeys.getPrivate(), "SHA256withECDSA", 199,
            new Extension(Extension.basicConstraints, true,
                new BasicConstraints(false).getEncoded()),
            new Extension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature).getEncoded()),
            new Extension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth).getEncoded()),
            new Extension(Extension.subjectAlternativeName, false, new GeneralNames(
                new GeneralName[] {
                    new GeneralName(GeneralName.dNSName, "www.example.com"),
                    new GeneralName(GeneralName.dNSName, "example.com")})
                .getEncoded()));
        show("root  ", root);
        show("issuer", ca);
        show("server", server);

        // RFC 5280 method 1: the SHA-1 digest of the public key bits
        byte[] keyBits = SubjectPublicKeyInfo.getInstance(
            serverKeys.getPublic().getEncoded()).getPublicKeyData().getBytes();
        byte[] byHand = MessageDigest.getInstance("SHA-1").digest(keyBits);
        byte[] inCert = SubjectKeyIdentifier.getInstance(
            JcaX509ExtensionUtils.parseExtensionValue(server.getExtensionValue(
                Extension.subjectKeyIdentifier.getId()))).getKeyIdentifier();
        IO.println("SKI by hand = SKI in certificate: "
            + Arrays.equals(byHand, inCert));

        // validate server -> issuing CA -> root, with the root as the trust anchor
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        PKIXParameters params =
            new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        params.setRevocationEnabled(false);   // revocation: the next chapter
        CertPathValidator validator = CertPathValidator.getInstance("PKIX");
        CertPath path = cf.generateCertPath(List.of(server, ca));
        validator.validate(path, params);
        IO.println("PKIX path server, issuing CA: valid");

        // the server's key signs a certificate of its own: it is not a CA
        X509Certificate fake = issue("C=PT,O=Crypto Notes,CN=bank.example.com",
            ecKeys("secp256r1").getPublic(), server, serverKeys.getPrivate(),
            "SHA256withECDSA", 199);
        try {
            validator.validate(
                cf.generateCertPath(List.of(fake, server, ca)), params);
            IO.println("fake accepted!");
        } catch (CertPathValidatorException e) {
            IO.println("PKIX path fake, server, issuing CA: rejected, "
                + e.getReason() + " at index " + e.getIndex());
        }
    }
}
