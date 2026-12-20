package com.crypto.ch9;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v1CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v1CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

/** A self-signed version 1 certificate, and its signature checked three ways. */
class BasicCertificate {
    static void main() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = gen.generateKeyPair();

        // 159 random bits: positive and at most 20 bytes, as RFC 5280 requires
        BigInteger serial = new BigInteger(159, new SecureRandom());
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        // a Bouncy Castle name string is in encoding order: the country first
        X500Name name = new X500Name("C=PT,O=Crypto Notes,CN=Basic Example");

        // issuer = subject: the certificate is signed with its own key
        X509v1CertificateBuilder builder = new JcaX509v1CertificateBuilder(
            name, serial, Date.from(now), Date.from(now.plus(Duration.ofDays(90))),
            name, pair.getPublic());
        ContentSigner signer =
            new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate());
        X509CertificateHolder holder = builder.build(signer);

        // the same certificate as a JDK object
        X509Certificate cert =
            new JcaX509CertificateConverter().getCertificate(holder);
        IO.println("version      : " + cert.getVersion());
        IO.println("subject      : " + cert.getSubjectX500Principal());
        IO.println("serial bits  : " + cert.getSerialNumber().bitLength());
        Duration validity = Duration.between(
            cert.getNotBefore().toInstant(), cert.getNotAfter().toInstant());
        IO.println("valid days   : " + validity.toDays());
        IO.println("signature alg: " + cert.getSigAlgName()
            + " (" + cert.getSigAlgOID() + ")");
        IO.println("sizes        : certificate " + cert.getEncoded().length
            + ", TBS " + cert.getTBSCertificate().length
            + ", signature " + cert.getSignature().length + " bytes");
        IO.println("same DER     : "
            + Arrays.equals(holder.getEncoded(), cert.getEncoded()));

        // 1. Bouncy Castle, 2. the JDK certificate, 3. by hand over the TBS bytes
        IO.println("BC verify    : " + holder.isSignatureValid(
            new JcaContentVerifierProviderBuilder().build(pair.getPublic())));
        cert.verify(pair.getPublic());
        IO.println("JDK verify   : true (no exception)");
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initVerify(pair.getPublic());
        sig.update(cert.getTBSCertificate());
        IO.println("by hand      : " + sig.verify(cert.getSignature()));

        // change one byte of the signed part: the signature no longer matches
        byte[] tbs = cert.getTBSCertificate();
        tbs[tbs.length - 80] ^= 1;
        sig.initVerify(pair.getPublic());
        sig.update(tbs);
        IO.println("changed TBS  : " + sig.verify(cert.getSignature()));
    }
}
