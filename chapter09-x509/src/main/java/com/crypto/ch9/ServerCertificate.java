package com.crypto.ch9;

import java.io.FileWriter;
import java.io.IOException;
import java.math.BigInteger;
import java.net.IDN;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** A TLS server certificate with alternative names and URLs, tested by handshakes. */
class ServerCertificate {
    static final String PKI = "http://pki.example.com/";

    static KeyPair ecKeys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }

    static X509Certificate issue(X500Name issuer, X500Name subject, PublicKey key,
            PrivateKey signer, PublicKey signerPublic, int days, Extension... exts)
            throws Exception {
        JcaX509ExtensionUtils utils = new JcaX509ExtensionUtils();
        Instant now = Instant.now();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(issuer,
            new BigInteger(159, new SecureRandom()), Date.from(now.minusSeconds(60)),
            Date.from(now.plus(Duration.ofDays(days))), subject, key);
        b.addExtension(Extension.subjectKeyIdentifier, false,
            utils.createSubjectKeyIdentifier(key));
        b.addExtension(Extension.authorityKeyIdentifier, false,
            utils.createAuthorityKeyIdentifier(signerPublic));
        for (Extension e : exts) {
            b.addExtension(e);
        }
        return new JcaX509CertificateConverter().getCertificate(
            b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(signer)));
    }

    static GeneralName uri(String url) {
        return new GeneralName(GeneralName.uniformResourceIdentifier, url);
    }

    /** Connects to the local server as if it were the host of the URL. */
    static String connect(SSLContext ctx, int port, String url) {
        String host = URI.create(url).getHost();
        if (host.startsWith("[")) {             // an IPv6 literal: [2001:db8::10]
            host = host.substring(1, host.length() - 1);
        }
        try (Socket raw = new Socket(InetAddress.getLoopbackAddress(), port);
             SSLSocket s = (SSLSocket) ctx.getSocketFactory()
                 .createSocket(raw, host, port, true)) {
            SSLParameters p = s.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");  // check the host name
            s.setSSLParameters(p);
            s.startHandshake();
            return "accepted";
        } catch (IOException e) {
            Throwable cause = e;
            while (cause.getCause() != null) {
                cause = cause.getCause();
            }
            return "rejected\n    " + cause.getMessage();
        }
    }

    static void main() throws Exception {
        KeyPair caKeys = ecKeys();
        KeyPair serverKeys = ecKeys();
        X500Name caName = new X500Name("C=PT,O=Crypto Notes,CN=Notes TLS CA");
        X509Certificate ca = issue(caName, caName, caKeys.getPublic(),
            caKeys.getPrivate(), caKeys.getPublic(), 3650,
            new Extension(Extension.basicConstraints, true,
                new BasicConstraints(0).getEncoded()),
            new Extension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign).getEncoded()));

        String idn = IDN.toASCII("bücher.example");   // an internationalized name
        GeneralNames san = new GeneralNames(new GeneralName[] {
            new GeneralName(GeneralName.dNSName, "www.example.com"),
            new GeneralName(GeneralName.dNSName, "example.com"),
            new GeneralName(GeneralName.dNSName, "*.api.example.com"),
            new GeneralName(GeneralName.dNSName, idn),
            new GeneralName(GeneralName.iPAddress, "192.0.2.10"),
            new GeneralName(GeneralName.iPAddress, "2001:db8::10")});
        AuthorityInformationAccess aia = new AuthorityInformationAccess(
            new AccessDescription[] {
                new AccessDescription(AccessDescription.id_ad_caIssuers,
                    uri(PKI + "notes-tls-ca.cer")),
                new AccessDescription(AccessDescription.id_ad_ocsp,
                    uri("http://ocsp.example.com/"))});
        CRLDistPoint crlDp = new CRLDistPoint(new DistributionPoint[] {
            new DistributionPoint(new DistributionPointName(
                new GeneralNames(uri(PKI + "notes-tls-ca.crl"))), null, null)});
        CertificatePolicies policies = new CertificatePolicies(new PolicyInformation(
            new ASN1ObjectIdentifier("2.23.140.1.2.1")));  // CA/B: domain validated

        X509Certificate server = issue(caName,
            new X500Name("CN=www.example.com"), serverKeys.getPublic(),
            caKeys.getPrivate(), caKeys.getPublic(), 199,
            new Extension(Extension.basicConstraints, true,
                new BasicConstraints(false).getEncoded()),
            new Extension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature).getEncoded()),
            new Extension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth).getEncoded()),
            new Extension(Extension.subjectAlternativeName, false, san.getEncoded()),
            new Extension(Extension.authorityInfoAccess, false, aia.getEncoded()),
            new Extension(Extension.cRLDistributionPoints, false, crlDp.getEncoded()),
            new Extension(Extension.certificatePolicies, false,
                policies.getEncoded()));
        try (JcaPEMWriter pem = new JcaPEMWriter(new FileWriter("server.pem"))) {
            pem.writeObject(server);
        }

        // the JDK returns each alternative name as a list: [tag, value]
        for (List<?> name : server.getSubjectAlternativeNames()) {
            IO.println("SAN tag " + name.get(0) + "   : " + name.get(1));
        }
        // the JDK has no getter for these: Bouncy Castle parses them
        Extensions exts = new JcaX509CertificateHolder(server).getExtensions();
        for (AccessDescription ad : AuthorityInformationAccess.fromExtensions(exts)
                .getAccessDescriptions()) {
            String method = ad.getAccessMethod().equals(AccessDescription.id_ad_ocsp)
                ? "OCSP     " : "caIssuers";
            IO.println("AIA " + method + " : " + ad.getAccessLocation()
                .getName());
        }
        for (DistributionPoint dp : CRLDistPoint.fromExtensions(exts)
                .getDistributionPoints()) {
            GeneralName[] names =
                GeneralNames.getInstance(dp.getDistributionPoint().getName())
                    .getNames();
            IO.println("CRL           : " + names[0].getName());
        }

        // a TLS server with the certificate, and a client that trusts only the CA
        KeyStore serverStore = KeyStore.getInstance("PKCS12");
        serverStore.load(null, null);
        char[] pw = "changeit".toCharArray();
        serverStore.setKeyEntry("server", serverKeys.getPrivate(), pw,
            new Certificate[] {server, ca});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(
            KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(serverStore, pw);
        SSLContext serverCtx = SSLContext.getInstance("TLSv1.3");
        serverCtx.init(kmf.getKeyManagers(), null, null);

        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("ca", ca);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(
            TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext clientCtx = SSLContext.getInstance("TLSv1.3");
        clientCtx.init(null, tmf.getTrustManagers(), null);

        try (SSLServerSocket listener = (SSLServerSocket) serverCtx
                .getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            Thread.ofVirtual().start(() -> {
                while (!listener.isClosed()) {
                    try (SSLSocket s = (SSLSocket) listener.accept()) {
                        s.startHandshake();
                    } catch (IOException e) {
                        // the client refused the certificate, or we are closing
                    }
                }
            });
            int port = listener.getLocalPort();
            for (String url : List.of(
                    "https://www.example.com/",
                    "https://WWW.Example.COM:8443/cart?item=7#top",
                    "https://example.com/",
                    "https://shop.api.example.com/v1/orders",
                    "https://api.example.com/",
                    "https://a.shop.api.example.com/",
                    "https://mail.example.com/",
                    "https://www.example.com.evil.test/",
                    "https://192.0.2.10/",
                    "https://[2001:db8::10]:8443/",
                    "https://192.0.2.11/",
                    "https://" + idn + "/")) {
                IO.println("%-44s %s".formatted(url, connect(clientCtx, port, url)));
            }
        }
    }
}
