package com.crypto.ch12;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

/** A PKCS#10 request with extension requests, and a CA that applies its policy. */
class Pkcs10Requests {

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair alice = kpg.generateKeyPair();

        // The requester asks for two names and, greedily, for a CA certificate
        ExtensionsGenerator wanted = new ExtensionsGenerator();
        wanted.addExtension(Extension.subjectAlternativeName, false,
            new GeneralNames(new GeneralName[] {
                new GeneralName(GeneralName.dNSName, "alice.example"),
                new GeneralName(GeneralName.dNSName, "www.bank.test") }));
        wanted.addExtension(Extension.basicConstraints, true,
            new BasicConstraints(true));
        PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(
                new X500Name("CN=Alice, O=Example"), alice.getPublic())
            .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest,
                wanted.generate())
            .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_challengePassword,
                new DERPrintableString("revoke-me-7"))
            .build(new JcaContentSignerBuilder("SHA256withECDSA")
                .build(alice.getPrivate()));
        byte[] der = csr.getEncoded();
        IO.println("CSR:                  " + der.length + " bytes, subject "
            + csr.getSubject());

        // The CA: check the signature first; it proves possession of the key
        JcaPKCS10CertificationRequest req = new JcaPKCS10CertificationRequest(der);
        IO.println("signature valid:      " + req.isSignatureValid(
            new JcaContentVerifierProviderBuilder().build(req.getPublicKey())));
        for (Attribute a : req.getAttributes()) {
            IO.println("attribute:            " + (a.getAttrType().equals(
                PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)
                ? "extensionRequest" : "challengePassword"));
        }

        // Then decide, extension by extension, what the certificate will contain
        Extensions asked = req.getRequestedExtensions();
        List<GeneralName> allowed = new ArrayList<>();
        for (GeneralName n : GeneralNames.fromExtensions(asked,
                Extension.subjectAlternativeName).getNames()) {
            boolean ok = n.getName().toString().endsWith(".example"); // our domain
            IO.println("requested SAN:        " + n.getName()
                + (ok ? " -> granted" : " -> refused"));
            if (ok) {
                allowed.add(n);
            }
        }
        IO.println("requested CA=true:    "
            + BasicConstraints.fromExtensions(asked).isCA() + " -> refused");

        KeyPair ca = kpg.generateKeyPair();
        long now = System.currentTimeMillis();
        X509CertificateHolder cert = new JcaX509v3CertificateBuilder(
                new X500Name("CN=Demo CA"), new BigInteger(64, new SecureRandom()),
                new Date(now), new Date(now + 90 * 86_400_000L),
                req.getSubject(), req.getPublicKey())
            .addExtension(Extension.basicConstraints, true,
                new BasicConstraints(false))
            .addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature))
            .addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(allowed.toArray(new GeneralName[0])))
            .build(new JcaContentSignerBuilder("SHA256withECDSA")
                .build(ca.getPrivate()));
        X509Certificate x509 = new JcaX509CertificateConverter().getCertificate(cert);
        x509.verify(ca.getPublic());
        IO.println("issued:               " + cert.getSubject()
            + ", SAN " + x509.getSubjectAlternativeNames()
            + ", basicConstraints " + x509.getBasicConstraints());

        // A changed byte in the subject breaks the signature
        byte[] name = csr.getSubject().getEncoded();
        int at = new String(der, StandardCharsets.ISO_8859_1)    // find the name
            .indexOf(new String(name, StandardCharsets.ISO_8859_1));
        der[at + name.length - 1] ^= 1;           // "Example" becomes "Exampld"
        PKCS10CertificationRequest bad = new PKCS10CertificationRequest(der);
        IO.println("altered: " + bad.getSubject() + ", valid "
            + bad.isSignatureValid(new JcaContentVerifierProviderBuilder()
                .build(bad.getSubjectPublicKeyInfo())));
    }
}
