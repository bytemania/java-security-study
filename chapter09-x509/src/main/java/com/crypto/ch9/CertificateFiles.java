package com.crypto.ch9;

import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertPath;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** DER and PEM files, CertificateFactory, bundles and certificate paths. */
class CertificateFiles {
    static X509Certificate selfSigned(String cn) throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        X500Name name = new X500Name("O=Crypto Notes,CN=" + cn);
        Instant now = Instant.now();
        return new JcaX509CertificateConverter().getCertificate(
            new JcaX509v3CertificateBuilder(name,
                new BigInteger(159, new SecureRandom()), Date.from(now),
                Date.from(now.plus(Duration.ofDays(30))), name, pair.getPublic())
            .build(new JcaContentSignerBuilder("Ed25519").build(pair.getPrivate())));
    }

    /** PEM (RFC 7468): Base64 in lines of 64 characters between two labels. */
    static String toPem(X509Certificate cert) throws Exception {
        Base64.Encoder b64 =
            Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII));
        return "-----BEGIN CERTIFICATE-----\n"
            + b64.encodeToString(cert.getEncoded())
            + "\n-----END CERTIFICATE-----\n";
    }

    static void main() throws Exception {
        X509Certificate alice = selfSigned("Alice");
        X509Certificate bob = selfSigned("Bob");
        byte[] der = alice.getEncoded();
        String pem = toPem(alice);
        IO.println("DER bytes      : " + der.length);
        IO.println("PEM characters : " + pem.length()
            + " in " + pem.lines().count() + " lines");

        // CertificateFactory reads DER and PEM alike
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Certificate fromDer = cf.generateCertificate(new ByteArrayInputStream(der));
        Certificate fromPem = cf.generateCertificate(
            new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        IO.println("DER = PEM      : " + fromDer.equals(fromPem));

        // a bundle: several PEM blocks, with text between them as OpenSSL writes it
        String bundle = "subject=CN=Alice\n" + pem + "subject=CN=Bob\n" + toPem(bob);
        Collection<? extends Certificate> all = cf.generateCertificates(
            new ByteArrayInputStream(bundle.getBytes(StandardCharsets.US_ASCII)));
        IO.println("bundle         : " + all.size() + " certificates");

        // Bouncy Castle reads the same PEM into an X509CertificateHolder
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            X509CertificateHolder holder =
                (X509CertificateHolder) parser.readObject();
            IO.println("BC PEMParser   : " + holder.getSubject()
                + ", same DER " + Arrays.equals(holder.getEncoded(), der));
        }

        // a fingerprint is a digest of the DER encoding, not part of the certificate
        byte[] fp = MessageDigest.getInstance("SHA-256").digest(der);
        IO.println("SHA-256 print  : "
            + HexFormat.ofDelimiter(":").withUpperCase().formatHex(fp, 0, 8)
            + ":...");

        // a CertPath holds an ordered list and has its own encodings
        CertPath path = cf.generateCertPath(List.of(alice, bob));
        IO.println("CertPath       : " + path.getCertificates().size()
            + " certificates, type " + path.getType());
        path.getEncodings().forEachRemaining(enc -> {
            try {
                IO.println("  " + "%-12s".formatted(enc)
                    + ": " + path.getEncoded(enc).length + " bytes");
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
    }
}
