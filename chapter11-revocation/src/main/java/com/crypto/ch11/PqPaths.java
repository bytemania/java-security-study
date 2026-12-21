package com.crypto.ch11;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** A classical root cross-signs an ML-DSA root; the JDK builds both paths. */
class PqPaths {

    static final Instant NOW = Instant.now();
    static final CertificateFactory CF = factory();
    static long serial;

    static void main() throws Exception {
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair oldRoot = ec.generateKeyPair();
        KeyPair newRoot = KeyPairGenerator.getInstance("ML-DSA-87").generateKeyPair();
        KeyPair caKeys = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        PublicKey kemKey = KeyPairGenerator.getInstance("ML-KEM-768")
            .generateKeyPair().getPublic();      // a KEM key cannot sign

        X509Certificate r1 = issue("Old Root", oldRoot.getPublic(), "Old Root",
            oldRoot, "SHA384withECDSA", true);
        X509Certificate r2 = issue("New Root", newRoot.getPublic(), "New Root",
            newRoot, "ML-DSA-87", true);
        X509Certificate cross = issue("New Root", newRoot.getPublic(), "Old Root",
            oldRoot, "SHA384withECDSA", true);
        X509Certificate ca = issue("PQ CA", caKeys.getPublic(), "New Root",
            newRoot, "ML-DSA-87", true);
        X509Certificate leaf = issue("kem.example.com", kemKey, "PQ CA",
            caKeys, "ML-DSA-65", false);

        // each CA publishes a CRL, signed with its own algorithm
        List<Object> store = new ArrayList<>(List.of(leaf, ca, cross, r2,
            crl("Old Root", oldRoot, "SHA384withECDSA"),
            crl("New Root", newRoot, "ML-DSA-87"),
            crl("PQ CA", caKeys, "ML-DSA-65")));
        IO.println("certificates: leaf " + leaf.getEncoded().length
            + ", CA " + ca.getEncoded().length + ", cross "
            + cross.getEncoded().length + ", new root " + r2.getEncoded().length
            + " bytes");
        build("old client, trusts Old Root", r1, store, leaf);
        build("new client, trusts New Root", r2, store, leaf);
    }

    static void build(String label, X509Certificate root, List<Object> store,
            X509Certificate leaf) throws Exception {
        X509CertSelector target = new X509CertSelector();
        target.setCertificate(leaf);
        PKIXBuilderParameters p = new PKIXBuilderParameters(
            Set.of(new TrustAnchor(root, null)), target);
        p.addCertStore(CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(store)));
        p.setRevocationEnabled(true);                   // with the CRLs above
        try {
            PKIXCertPathBuilderResult r = (PKIXCertPathBuilderResult)
                CertPathBuilder.getInstance("PKIX").build(p);
            List<String> sigs = new ArrayList<>();
            int bytes = 0;
            for (var c : r.getCertPath().getCertificates()) {
                sigs.add(((X509Certificate) c).getSigAlgName());
                bytes += c.getEncoded().length;
            }
            IO.println(label + ": valid, " + sigs.size()
                + " certificates, " + bytes + " bytes\n  signatures " + sigs
                + "\n  only post-quantum signatures: "
                + sigs.stream().allMatch(s -> s.startsWith("ML-DSA")));
        } catch (CertPathBuilderException e) {
            IO.println(label + ": " + e.getMessage());
        }
    }

    static Object crl(String issuer, KeyPair keys, String alg) throws Exception {
        X509v2CRLBuilder b = new X509v2CRLBuilder(new X500Name("CN=" + issuer),
            Date.from(NOW.minus(Duration.ofMinutes(1))));
        b.setNextUpdate(Date.from(NOW.plus(Duration.ofDays(7))));
        return CF.generateCRL(new ByteArrayInputStream(b.build(
            new JcaContentSignerBuilder(alg).build(keys.getPrivate())).getEncoded()));
    }

    /** A CA certificate, or an end-entity certificate for a KEM key. */
    static X509Certificate issue(String subject, PublicKey key, String issuer,
            KeyPair signer, String alg, boolean isCa) throws Exception {
        JcaX509ExtensionUtils u = new JcaX509ExtensionUtils();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
            new X500Name("CN=" + issuer), BigInteger.valueOf(++serial),
            Date.from(NOW.minus(Duration.ofMinutes(1))),
            Date.from(NOW.plus(Duration.ofDays(365))),
            new X500Name("CN=" + subject), key);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(isCa
            ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.keyEncipherment));
        b.addExtension(Extension.subjectKeyIdentifier, false,
            u.createSubjectKeyIdentifier(key));
        b.addExtension(Extension.authorityKeyIdentifier, false,
            u.createAuthorityKeyIdentifier(signer.getPublic()));
        return new JcaX509CertificateConverter().getCertificate(b.build(
            new JcaContentSignerBuilder(alg).build(signer.getPrivate())));
    }

    static CertificateFactory factory() {
        try {
            return CertificateFactory.getInstance("X.509");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
