package com.crypto.ch11;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** A CA issues a CRL with Bouncy Castle; the JDK reads and checks it. */
class CrlBasics {

    static void main() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
        KeyPair caKeys = kpg.generateKeyPair();
        Instant now = Instant.now();
        X509Certificate ca = caCertificate(caKeys, now);

        // the CRL: who signs it, when it was made, when the next one is due
        X509v2CRLBuilder crl = new X509v2CRLBuilder(
            X500Name.getInstance(ca.getSubjectX500Principal().getEncoded()),
            Date.from(now));
        crl.setNextUpdate(Date.from(now.plus(Duration.ofDays(7))));

        // entry 1: key compromise, with the date the key was probably lost
        ExtensionsGenerator entry = new ExtensionsGenerator();
        entry.addExtension(Extension.reasonCode, false,
            CRLReason.lookup(CRLReason.keyCompromise));
        entry.addExtension(Extension.invalidityDate, false,
            new ASN1GeneralizedTime(Date.from(now.minus(Duration.ofDays(3)))));
        crl.addCRLEntry(BigInteger.valueOf(1001), Date.from(now),
            entry.generate());
        // entry 2: replaced by a new certificate; entry 3: no reason given
        crl.addCRLEntry(BigInteger.valueOf(1002), Date.from(now),
            CRLReason.superseded);
        crl.addCRLEntry(BigInteger.valueOf(1003), Date.from(now),
            CRLReason.unspecified);

        // CRL extensions: the issuer's key identifier and a sequence number
        crl.addExtension(Extension.authorityKeyIdentifier, false,
            new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(ca));
        crl.addExtension(Extension.cRLNumber, false,
            new ASN1Integer(1));

        ContentSigner signer =
            new JcaContentSignerBuilder("SHA256withECDSA").build(caKeys.getPrivate());
        X509CRLHolder holder = crl.build(signer);
        byte[] der = holder.getEncoded();

        // the JDK reads the DER, as it would after a download
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509CRL jdkCrl =
            (X509CRL) cf.generateCRL(new ByteArrayInputStream(der));
        jdkCrl.verify(ca.getPublicKey());
        IO.println("CRL size       : " + der.length + " bytes, 3 entries");
        IO.println("issuer         : " + jdkCrl.getIssuerX500Principal());
        IO.println("signature      : " + jdkCrl.getSigAlgName()
            + ", verifies");
        IO.println("valid for      : " + Duration.between(
            jdkCrl.getThisUpdate().toInstant(),
            jdkCrl.getNextUpdate().toInstant()).toDays() + " days");
        IO.println("CRL extensions : "
            + jdkCrl.getNonCriticalExtensionOIDs());
        for (X509CRLEntry e : jdkCrl.getRevokedCertificates()) {
            IO.println("serial " + e.getSerialNumber() + "    : "
                + e.getRevocationReason() + ", entry extensions "
                + e.getNonCriticalExtensionOIDs());
        }
        IO.println("CA cert revoked: " + jdkCrl.isRevoked(ca));
        IO.println("1001 in CRL    : "
            + (jdkCrl.getRevokedCertificate(BigInteger.valueOf(1001)) != null));
        IO.println("1004 in CRL    : "
            + (jdkCrl.getRevokedCertificate(BigInteger.valueOf(1004)) != null));
    }

    /** A self-signed CA that may sign certificates and CRLs. */
    static X509Certificate caCertificate(KeyPair keys, Instant now)
            throws Exception {
        X500Name name = new X500Name("C=PT,O=Crypto Notes,CN=Notes CA");
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
            name, BigInteger.ONE, Date.from(now.minus(Duration.ofMinutes(1))),
            Date.from(now.plus(Duration.ofDays(3650))), name, keys.getPublic());
        JcaX509ExtensionUtils u = new JcaX509ExtensionUtils();
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        b.addExtension(Extension.keyUsage, true,
            new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false,
            u.createSubjectKeyIdentifier(keys.getPublic()));
        ContentSigner s = new JcaContentSignerBuilder("SHA256withECDSA")
            .build(keys.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(b.build(s));
    }
}
