package com.crypto.ch9;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** A self-signed server certificate: rejected by default, trusted once pinned. */
class SelfSignedCertificate {
    static final char[] PW = "changeit".toCharArray();

    /** A certificate for localhost: issuer = subject, signed by its own key. */
    static X509Certificate selfSigned(KeyPair pair) throws Exception {
        X500Name name = new X500Name("CN=localhost");
        Instant now = Instant.now();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name,
            new BigInteger(159, new SecureRandom()), Date.from(now.minusSeconds(60)),
            Date.from(now.plus(Duration.ofDays(30))), name, pair.getPublic());
        b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(
            new GeneralName[] {
                new GeneralName(GeneralName.dNSName, "localhost"),
                new GeneralName(GeneralName.iPAddress, "127.0.0.1")}));
        return new JcaX509CertificateConverter().getCertificate(
            b.build(new JcaContentSignerBuilder("SHA256withECDSA")
                .build(pair.getPrivate())));
    }

    static KeyPair ecKeys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }

    /** A TLS server that presents the certificate; returns its port. */
    static int server(KeyPair pair, X509Certificate cert) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("server", pair.getPrivate(), PW, new Certificate[] {cert});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(
            KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PW);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, null);
        SSLServerSocket listener = (SSLServerSocket) ctx.getServerSocketFactory()
            .createServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread.ofVirtual().start(() -> {
            while (true) {
                try (SSLSocket s = (SSLSocket) listener.accept()) {
                    s.startHandshake();
                } catch (IOException e) {
                    // the client refused the certificate
                }
            }
        });
        return listener.getLocalPort();
    }

    /** A client that trusts the given store; null means the JDK's cacerts. */
    static SSLContext client(KeyStore trusted) throws Exception {
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(
            TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trusted);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, tmf.getTrustManagers(), null);
        return ctx;
    }

    static String connect(SSLContext ctx, int port, String host) {
        try (Socket raw = new Socket(InetAddress.getLoopbackAddress(), port);
             SSLSocket s = (SSLSocket) ctx.getSocketFactory()
                 .createSocket(raw, host, port, true)) {
            SSLParameters p = s.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");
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
        KeyPair keys = ecKeys();
        X509Certificate cert = selfSigned(keys);
        IO.println("issuer = subject     : "
            + cert.getIssuerX500Principal().equals(cert.getSubjectX500Principal()));
        cert.verify(cert.getPublicKey());         // throws if the signature is bad
        IO.println("verifies with own key: true");
        IO.println("a CA                 : "
            + (cert.getBasicConstraints() >= 0));

        int port = server(keys, cert);

        // 1. a client with the JDK's trust store: no CA vouches for the certificate
        IO.println("%-38s %s".formatted("cacerts, localhost",
            connect(client(null), port, "localhost")));

        // 2. a client that pins this certificate as its only trust anchor
        KeyStore pinned = KeyStore.getInstance("PKCS12");
        pinned.load(null, null);
        pinned.setCertificateEntry("localhost", cert);
        SSLContext pinnedCtx = client(pinned);
        IO.println("%-38s %s".formatted("pinned, localhost",
            connect(pinnedCtx, port, "localhost")));
        IO.println("%-38s %s".formatted("pinned, 127.0.0.1",
            connect(pinnedCtx, port, "127.0.0.1")));
        IO.println("%-38s %s".formatted("pinned, www.example.com",
            connect(pinnedCtx, port, "www.example.com")));

        // 3. an attacker makes a certificate with the same name, but another key
        KeyPair attacker = ecKeys();
        int fakePort = server(attacker, selfSigned(attacker));
        IO.println("%-38s %s".formatted("pinned, attacker's localhost",
            connect(pinnedCtx, fakePort, "localhost")));
    }
}
