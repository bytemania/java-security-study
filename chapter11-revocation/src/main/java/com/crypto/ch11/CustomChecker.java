package com.crypto.ch11;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** A critical private extension, and a PKIXCertPathChecker that handles it. */
class CustomChecker {

    // under 32473, the enterprise number that RFC 5612 reserves for examples
    static final String ENV = "1.3.6.1.4.1.32473.1";

    /** Accepts a certificate only if its environment is "production". */
    static class EnvironmentChecker extends PKIXCertPathChecker {
        @Override public void init(boolean forward) {
            IO.println("  init, forward = " + forward);
        }
        @Override public boolean isForwardCheckingSupported() { return false; }
        @Override public Set<String> getSupportedExtensions() {
            return Set.of(ENV);
        }
        @Override public void check(Certificate c, Collection<String> unresolved)
                throws CertPathValidatorException {
            X509Certificate x = (X509Certificate) c;
            byte[] ext = x.getExtensionValue(ENV);
            String env = ext == null ? "(none)" : DERUTF8String.getInstance(
                ASN1OctetString.getInstance(ext).getOctets()).getString();
            IO.println("  check " + x.getSubjectX500Principal().getName()
                .replaceAll(",.*", "") + ": environment " + env);
            if (ext != null && !env.equals("production")) {
                throw new CertPathValidatorException("not for production");
            }
            unresolved.remove(ENV);            // tell the validator: handled
        }
    }

    static void main() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
        KeyPair rootKeys = kpg.generateKeyPair(), caKeys = kpg.generateKeyPair();
        X509Certificate root = issue("Root", "Root", rootKeys, rootKeys, 1, null);
        X509Certificate ca = issue("CA", "Root", caKeys, rootKeys, 2, "production");
        X509Certificate prod = issue("prod", "CA", kpg.generateKeyPair(), caKeys, 3,
            "production");
        X509Certificate test = issue("test", "CA", kpg.generateKeyPair(), caKeys, 4,
            "test");

        IO.println("no checker:");
        validate(root, List.of(prod, ca), null);
        IO.println("with the checker:");
        validate(root, List.of(prod, ca), new EnvironmentChecker());
        validate(root, List.of(test, ca), new EnvironmentChecker());
    }

    static void validate(X509Certificate root, List<X509Certificate> path,
            PKIXCertPathChecker checker) throws Exception {
        PKIXParameters p = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        p.setRevocationEnabled(false);
        if (checker != null) {
            p.addCertPathChecker(checker);
        }
        try {
            CertPathValidator.getInstance("PKIX").validate(
                CertificateFactory.getInstance("X.509").generateCertPath(path), p);
            IO.println("  -> valid");
        } catch (CertPathValidatorException e) {
            IO.println("  -> rejected at index " + e.getIndex() + ": "
                + e.getMessage());
        }
    }

    /** Serial numbers 1 and 2 are CAs; env adds the private extension. */
    static X509Certificate issue(String cn, String issuer, KeyPair keys,
            KeyPair signer, long serial, String env) throws Exception {
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
            new X500Name("CN=" + issuer), BigInteger.valueOf(serial),
            Date.from(now.minus(Duration.ofMinutes(1))),
            Date.from(now.plus(Duration.ofDays(30))),
            new X500Name("CN=" + cn), keys.getPublic());
        b.addExtension(Extension.basicConstraints, true,
            new BasicConstraints(serial <= 2));
        if (env != null) {    // critical: a validator that does not know it fails
            b.addExtension(new ASN1ObjectIdentifier(ENV), true,
                new DERUTF8String(env));
        }
        return new JcaX509CertificateConverter().getCertificate(b.build(
            new JcaContentSignerBuilder("SHA256withECDSA")
                .build(signer.getPrivate())));
    }
}
