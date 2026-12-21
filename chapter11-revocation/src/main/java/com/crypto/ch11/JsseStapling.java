package com.crypto.ch11;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.Req;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/** OCSP stapling: the server fetches the response, the client checks it. */
class JsseStapling {

    static final Instant NOW = Instant.now();
    static final X500Name CA = new X500Name("CN=Notes CA");
    static final AtomicInteger REQUESTS = new AtomicInteger();
    static X509Certificate ca;
    static PrivateKey caKey;

    static void main() throws Exception {
        System.setProperty("jdk.tls.server.enableStatusRequestExtension", "true");
        System.setProperty("com.sun.net.ssl.checkRevocation", "true");  // client

        HttpServer http =
            HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext("/", JsseStapling::answer);
        http.start();
        String url = "http://127.0.0.1:" + http.getAddress().getPort() + "/";

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
        KeyPair caKeys = kpg.generateKeyPair();
        caKey = caKeys.getPrivate();
        ca = issue(CA, 1, caKeys, null);

        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("ca", ca);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(trust);
        SSLContext client = SSLContext.getInstance("TLSv1.3");
        client.init(null, tmf.getTrustManagers(), null);

        for (long serial : new long[] {5001, 5002}) {      // 5002 is revoked
            KeyPair keys = kpg.generateKeyPair();
            X509Certificate cert = issue(new X500Name("CN=localhost"), serial,
                keys, url);
            SSLServerSocket server = server(keys, cert);
            for (int i = 1; i <= 2; i++) {
                String result;
                try (SSLSocket s = (SSLSocket) client.getSocketFactory()
                        .createSocket("localhost", server.getLocalPort())) {
                    s.startHandshake();
                    result = "accepted";
                } catch (IOException e) {
                    result = "refused\n  " + e.getMessage()
                        .replaceAll("PKIX path.*Exception: |, revocation date.*", "");
                }
                IO.println("server " + serial + ", connection " + i
                    + ", OCSP requests so far " + REQUESTS.get() + ": " + result);
            }
            server.close();
        }
        http.stop(0);
    }

    /** A TLS 1.3 server that accepts connections and says nothing. */
    static SSLServerSocket server(KeyPair keys, X509Certificate cert)
            throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("server", keys.getPrivate(), "pw".toCharArray(),
            new Certificate[] {cert, ca});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(ks, "pw".toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, null);
        SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory()
            .createServerSocket(0);
        Thread.ofVirtual().start(() -> {
            while (!ss.isClosed()) {
                try (SSLSocket s = (SSLSocket) ss.accept()) {
                    s.startHandshake();
                    s.getInputStream().read();
                } catch (IOException e) {
                    // the client refused the certificate, or the socket closed
                }
            }
        });
        return ss;
    }

    /** The OCSP responder of the CA: 5002 is revoked, all else is good. */
    static void answer(HttpExchange ex) throws IOException {
        REQUESTS.incrementAndGet();
        try (ex) {
            byte[] der = ex.getRequestMethod().equals("GET")
                ? Base64.getDecoder().decode(URLDecoder.decode(ex.getRequestURI()
                    .getRawPath().substring(1), StandardCharsets.US_ASCII))
                : ex.getRequestBody().readAllBytes();
            BasicOCSPRespBuilder b = new BasicOCSPRespBuilder(
                SubjectPublicKeyInfo.getInstance(ca.getPublicKey().getEncoded()),
                new JcaDigestCalculatorProviderBuilder().build()
                    .get(CertificateID.HASH_SHA1));
            for (Req r : new OCSPReq(der).getRequestList()) {
                CertificateID id = r.getCertID();
                b.addResponse(id, id.getSerialNumber().intValue() == 5002
                    ? new RevokedStatus(Date.from(NOW), CRLReason.keyCompromise)
                    : CertificateStatus.GOOD,
                    new Date(), Date.from(NOW.plus(Duration.ofDays(4))));
            }
            byte[] out = new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL,
                b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(caKey),
                    null, new Date())).getEncoded();
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
        } catch (Exception e) {
            throw new IOException(e);
        }
    }

    /** The CA, or a server certificate for localhost with the OCSP URL. */
    static X509Certificate issue(X500Name subject, long serial, KeyPair keys,
            String ocspUrl) throws Exception {
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(CA,
            BigInteger.valueOf(serial), Date.from(NOW.minus(Duration.ofMinutes(1))),
            Date.from(NOW.plus(Duration.ofDays(90))), subject, keys.getPublic());
        b.addExtension(Extension.basicConstraints, true,
            new BasicConstraints(ocspUrl == null));
        if (ocspUrl != null) {
            b.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, "localhost")));
            b.addExtension(Extension.authorityInfoAccess, false,
                new AuthorityInformationAccess(new AccessDescription(
                    AccessDescription.id_ad_ocsp, new GeneralName(
                        GeneralName.uniformResourceIdentifier, ocspUrl))));
        }
        return new JcaX509CertificateConverter().getCertificate(b.build(
            new JcaContentSignerBuilder("SHA256withECDSA").build(caKey)));
    }
}
