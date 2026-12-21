package com.crypto.ch11;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** PKIX validation in the JDK, with CRLs, and the ways a path fails. */
class PathValidation {

    static final Instant NOW = Instant.now();
    static final KeyPairGenerator KPG = generator();
    static final CertificateFactory CF = factory();

    record Node(X509Certificate cert, KeyPair keys) {}

    static void main() throws Exception {
        Node root = issue("Notes Root", null, 0, 1, null);
        Node ca = issue("Notes CA", root, 0, 2, "example.com");  // path length 0
        Node leaf = issue("www.example.com", ca, -1, 100, null);
        Node bad = issue("www.evil.org", ca, -1, 101, null);
        Node sub = issue("Notes Sub CA", ca, 0, 102, null);       // a CA below 0
        Node deep = issue("api.example.com", sub, -1, 200, null);

        Object rootCrl = crl(root, 7);                     // empty, fresh CRLs
        Object caCrl = crl(ca, 7);
        Object caCrlRevoked = crl(ca, 7, 100);             // revokes the leaf
        Object rootCrlRevoked = crl(root, 7, 2);           // revokes the CA
        Object caCrlStale = crl(ca, -1);                   // nextUpdate passed

        test("valid path          ", root, NOW, List.of(leaf, ca), rootCrl, caCrl);
        test("leaf revoked        ", root, NOW, List.of(leaf, ca), rootCrl,
            caCrlRevoked);
        test("CA revoked          ", root, NOW, List.of(leaf, ca), rootCrlRevoked,
            caCrl);
        test("no CRL for the CA   ", root, NOW, List.of(leaf, ca), rootCrl);
        test("stale CRL           ", root, NOW, List.of(leaf, ca), rootCrl,
            caCrlStale);
        test("in 100 days         ", root, NOW.plus(Duration.ofDays(100)),
            List.of(leaf, ca));
        test("name not permitted  ", root, NOW, List.of(bad, ca));
        test("path too long       ", root, NOW, List.of(deep, sub, ca));
    }

    /** Validates the path; with CRLs given, revocation is checked too. */
    static void test(String label, Node anchor, Instant when, List<Node> path,
            Object... crls) throws Exception {
        PKIXParameters p = new PKIXParameters(
            Set.of(new TrustAnchor(anchor.cert(), null)));
        p.setDate(Date.from(when));
        p.setRevocationEnabled(crls.length > 0);
        p.addCertStore(CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(List.of(crls))));
        List<X509Certificate> certs = new ArrayList<>();
        path.forEach(n -> certs.add(n.cert()));
        try {
            CertPathValidator.getInstance("PKIX")
                .validate(CF.generateCertPath(certs), p);
            IO.println(label + ": valid");
        } catch (CertPathValidatorException e) {
            IO.println(label + ": " + e.getReason() + " at index "
                + e.getIndex());
        }
    }

    /** A CRL from the issuer, valid for the days given, revoking serials. */
    static Object crl(Node issuer, int days, long... serials) throws Exception {
        X509v2CRLBuilder b = new X509v2CRLBuilder(name(issuer.cert()),
            Date.from(NOW.minus(Duration.ofDays(2))));
        b.setNextUpdate(Date.from(NOW.plus(Duration.ofDays(days))));
        for (long s : serials) {
            b.addCRLEntry(BigInteger.valueOf(s), Date.from(NOW),
                CRLReason.keyCompromise);
        }
        byte[] der = b.build(new JcaContentSignerBuilder("SHA256withECDSA")
            .build(issuer.keys().getPrivate())).getEncoded();
        return CF.generateCRL(new ByteArrayInputStream(der));
    }

    /** pathLen >= 0 makes a CA; permitted adds a DNS name constraint. */
    static Node issue(String cn, Node issuer, int pathLen, long serial,
            String permitted) throws Exception {
        KeyPair keys = KPG.generateKeyPair();
        X500Name subject = new X500Name("C=PT,O=Crypto Notes,CN=" + cn);
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
            issuer == null ? subject : name(issuer.cert()),
            BigInteger.valueOf(serial), Date.from(NOW.minus(Duration.ofDays(1))),
            Date.from(NOW.plus(Duration.ofDays(pathLen < 0 ? 90 : 3650))),
            subject, keys.getPublic());
        if (pathLen >= 0) {
            b.addExtension(Extension.basicConstraints, true,
                issuer == null ? new BasicConstraints(true)
                               : new BasicConstraints(pathLen));
            b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        } else {
            b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature));
            b.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, cn)));
        }
        if (permitted != null) {
            b.addExtension(Extension.nameConstraints, true,
                new NameConstraints(new GeneralSubtree[] {new GeneralSubtree(
                    new GeneralName(GeneralName.dNSName, permitted))}, null));
        }
        KeyPair signer = issuer == null ? keys : issuer.keys();
        return new Node(new JcaX509CertificateConverter().getCertificate(
            b.build(new JcaContentSignerBuilder("SHA256withECDSA")
                .build(signer.getPrivate()))), keys);
    }

    static X500Name name(X509Certificate c) {
        return X500Name.getInstance(c.getSubjectX500Principal().getEncoded());
    }

    static KeyPairGenerator generator() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(256);
            return g;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static CertificateFactory factory() {
        try {
            return CertificateFactory.getInstance("X.509");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
