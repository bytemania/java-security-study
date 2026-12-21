package com.crypto.ch11;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** CertPathBuilder finds a path in a bag of certificates, to either root. */
class PathBuilding {

    static void main() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(384);
        KeyPair oldRoot = kpg.generateKeyPair(), newRoot = kpg.generateKeyPair();
        KeyPair caKeys = kpg.generateKeyPair(), other = kpg.generateKeyPair();

        X509Certificate r1 = issue("Old Root", oldRoot, "Old Root", oldRoot, true);
        X509Certificate r2 = issue("New Root", newRoot, "New Root", newRoot, true);
        // the cross-certificate: the new root's name and key, signed by the old
        X509Certificate cross = issue("New Root", newRoot, "Old Root", oldRoot, true);
        X509Certificate ca = issue("Issuing CA", caKeys, "New Root", newRoot, true);
        X509Certificate leaf = issue("www.example.com", kpg.generateKeyPair(),
            "Issuing CA", caKeys, false);
        X509Certificate noise1 = issue("Other CA", other, "Other CA", other, true);
        X509Certificate noise2 = issue("mail.other.org", kpg.generateKeyPair(),
            "Other CA", other, false);

        // what a protocol might deliver: unordered, with extra certificates
        List<X509Certificate> bag = new ArrayList<>(
            List.of(leaf, ca, cross, r2, noise1, noise2));
        Collections.shuffle(bag);
        CertStore store = CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(bag));

        build("trusts the old root", Set.of(r1), store, leaf);
        build("trusts the new root", Set.of(r2), store, leaf);
        build("trusts another root", Set.of(noise1), store, leaf);
    }

    static void build(String label, Set<X509Certificate> roots, CertStore store,
            X509Certificate target) throws Exception {
        X509CertSelector wanted = new X509CertSelector();    // the end entity
        wanted.setSubject(target.getSubjectX500Principal());
        PKIXBuilderParameters p = new PKIXBuilderParameters(roots.stream()
            .map(r -> new TrustAnchor(r, null)).collect(Collectors.toSet()), wanted);
        p.addCertStore(store);
        p.setRevocationEnabled(false);
        try {
            PKIXCertPathBuilderResult r = (PKIXCertPathBuilderResult)
                CertPathBuilder.getInstance("PKIX").build(p);
            List<X509Certificate> path = r.getCertPath().getCertificates()
                .stream().map(c -> (X509Certificate) c).toList();
            X509Certificate last = path.get(path.size() - 1);
            IO.println(label + ":\n  " + path.stream()
                .map(c -> cn(c.getSubjectX500Principal().getName()))
                .collect(Collectors.joining(" <- "))
                + "\n  last one issued by " + cn(last.getIssuerX500Principal()
                    .getName()) + ", anchor " + cn(r.getTrustAnchor()
                    .getTrustedCert().getSubjectX500Principal().getName()));
        } catch (CertPathBuilderException e) {
            IO.println(label + ": " + e.getMessage());
        }
    }

    static String cn(String name) {
        return name.substring(3);       // "CN=New Root" -> "New Root"
    }

    static X509Certificate issue(String subject, KeyPair keys, String issuer,
            KeyPair signer, boolean isCa) throws Exception {
        Instant now = Instant.now();
        JcaX509ExtensionUtils u = new JcaX509ExtensionUtils();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
            new X500Name("CN=" + issuer), new BigInteger(64, new SecureRandom()),
            Date.from(now.minus(Duration.ofMinutes(1))),
            Date.from(now.plus(Duration.ofDays(365))),
            new X500Name("CN=" + subject), keys.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(isCa
            ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        b.addExtension(Extension.subjectKeyIdentifier, false,
            u.createSubjectKeyIdentifier(keys.getPublic()));
        b.addExtension(Extension.authorityKeyIdentifier, false,
            u.createAuthorityKeyIdentifier(signer.getPublic()));
        return new JcaX509CertificateConverter().getCertificate(b.build(
            new JcaContentSignerBuilder("SHA384withECDSA")
                .build(signer.getPrivate())));
    }
}
