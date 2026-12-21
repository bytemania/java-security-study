package com.crypto.ch11;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.CertPathParameters;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.PKIXExtendedParameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** The next full CRL, a delta CRL, and who understands the delta. */
class CrlUpdate {

    static final X500Name CA = new X500Name("C=PT,O=Crypto Notes,CN=Notes CA");
    static final Instant NOW = Instant.now();
    static PublicKey caKey;   // for the authority key identifier of each CRL

    static void main() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
        KeyPair caKeys = kpg.generateKeyPair();
        caKey = caKeys.getPublic();
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA")
            .build(caKeys.getPrivate());
        X509Certificate ca = issue(CA, BigInteger.ONE, caKeys.getPublic(),
            signer, true);
        X509Certificate leaf = issue(new X500Name("C=PT,CN=www.example.com"),
            BigInteger.valueOf(1002), kpg.generateKeyPair().getPublic(),
            signer, false);

        // CRL number 1: one revocation
        X509v2CRLBuilder b1 = start(1);
        b1.addCRLEntry(BigInteger.valueOf(1001), Date.from(NOW),
            CRLReason.keyCompromise);
        X509CRLHolder crl1 = b1.build(signer);

        // CRL number 2, complete: everything in CRL 1, plus the leaf
        X509v2CRLBuilder b2 = start(2);
        b2.addCRL(crl1);
        b2.addCRLEntry(leaf.getSerialNumber(), Date.from(NOW),
            CRLReason.superseded);
        X509CRLHolder crl2 = b2.build(signer);

        // CRL number 2, delta: only the changes since base CRL number 1
        X509v2CRLBuilder d2 = start(2);
        d2.addExtension(Extension.deltaCRLIndicator, true, new ASN1Integer(1));
        d2.addCRLEntry(leaf.getSerialNumber(), Date.from(NOW),
            CRLReason.superseded);
        X509CRLHolder delta = d2.build(signer);

        for (var c : List.of(crl1, crl2, delta)) {
            IO.println("%-12s: entries %d, %d bytes".formatted(
                (c == delta ? "delta CRL 2" : "full CRL "
                    + (c == crl1 ? 1 : 2)),
                c.getRevokedCertificates().size(), c.getEncoded().length));
        }

        // is the leaf revoked? JDK and BC, with CRL 1 plus the delta
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509CRL j1 = toJdk(cf, crl1), j2 = toJdk(cf, crl2), jd = toJdk(cf, delta);
        IO.println("JDK, CRL 1 + delta: " + validate(cf, ca, leaf,
            List.of(j1, jd), null));
        IO.println("JDK, full CRL 2   : " + validate(cf, ca, leaf,
            List.of(j2), null));
        IO.println("BC,  CRL 1 + delta: " + validate(cf, ca, leaf,
            List.of(j1, jd), "BC"));

        // how a complete CRL grows
        for (int n : new int[] {0, 1, 1000, 100_000}) {
            X509v2CRLBuilder g = start(3);
            for (int i = 0; i < n; i++) {
                g.addCRLEntry(BigInteger.valueOf(0x7000_0000_0000_0000L + i)
                    .shiftLeft(64), Date.from(NOW), CRLReason.keyCompromise);
            }
            IO.println("entries %,7d: %,10d bytes".formatted(
                n, g.build(signer).getEncoded().length));
        }
    }

    static X509v2CRLBuilder start(int number) throws Exception {
        X509v2CRLBuilder b = new X509v2CRLBuilder(CA, Date.from(NOW));
        b.setNextUpdate(Date.from(NOW.plus(Duration.ofDays(7))));
        b.addExtension(Extension.cRLNumber, false, new ASN1Integer(number));
        b.addExtension(Extension.authorityKeyIdentifier, false,
            new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(caKey));
        return b;
    }

    static X509CRL toJdk(CertificateFactory cf, X509CRLHolder h) throws Exception {
        return (X509CRL) cf.generateCRL(new ByteArrayInputStream(h.getEncoded()));
    }

    /** Validates [leaf] under the CA, with the CRLs given. */
    static String validate(CertificateFactory cf, X509Certificate ca,
            X509Certificate leaf, List<X509CRL> crls, String provider)
            throws Exception {
        PKIXParameters p = new PKIXParameters(Set.of(new TrustAnchor(ca, null)));
        p.addCertStore(CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(crls)));
        p.setRevocationEnabled(true);
        CertPathValidator v = CertPathValidator.getInstance("PKIX");
        CertPathParameters params = p;
        if (provider != null) {   // BC reads delta CRLs when asked to
            v = CertPathValidator.getInstance("PKIX", new BouncyCastleProvider());
            params = new PKIXExtendedParameters.Builder(p)
                .setUseDeltasEnabled(true).build();
        }
        try {
            v.validate(cf.generateCertPath(List.of(leaf)), params);
            return "valid";
        } catch (CertPathValidatorException e) {
            return "rejected, " + e.getReason() + "\n  " + e.getMessage()
                .replaceAll(", revocation date.*| after [^,]*", "");
        }
    }

    static X509Certificate issue(X500Name subject, BigInteger serial,
            PublicKey key, ContentSigner signer, boolean isCa) throws Exception {
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(CA, serial,
            Date.from(NOW.minus(Duration.ofMinutes(1))),
            Date.from(NOW.plus(Duration.ofDays(90))), subject, key);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(isCa
            ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        b.addExtension(Extension.authorityKeyIdentifier, false,
            new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(caKey));
        if (isCa) {
            b.addExtension(Extension.subjectKeyIdentifier, false,
                new JcaX509ExtensionUtils().createSubjectKeyIdentifier(key));
        }
        return new JcaX509CertificateConverter().getCertificate(b.build(signer));
    }
}
