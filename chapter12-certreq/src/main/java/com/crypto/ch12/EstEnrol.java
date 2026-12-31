package com.crypto.ch12;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.X509TrustManager;

import org.bouncycastle.asn1.est.AttrOrOID;
import org.bouncycastle.asn1.est.CsrAttrs;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSAbsentContent;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.est.CACertsResponse;
import org.bouncycastle.est.ESTException;
import org.bouncycastle.est.ESTService;
import org.bouncycastle.est.EnrollmentResponse;
import org.bouncycastle.est.jcajce.JcaHttpAuthBuilder;
import org.bouncycastle.est.jcajce.JcaJceUtils;
import org.bouncycastle.est.jcajce.JsseESTServiceBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.util.CollectionStore;
import org.bouncycastle.util.Store;

/** EST (RFC 7030) with a small JDK HttpsServer as the server and BC as the client. */
class EstEnrol {

    static final String CSR_ATTRS =                       // RFC 9908, Section 5.5
        "MC4GCSqGSIb3DQEJBzASBgcqhkjOPQIBMQcGBSuBBAAiBgNVBAUGCCqGSM49BAMD";
    static final String USER = "device-17";
    static final char[] PASSWORD = "one-time-secret".toCharArray();
    static final String EST = "/.well-known/est/";
    static final Map<String, String> NAMES = Map.of(
        "1.2.840.113549.1.9.7", "challengePassword",
        "1.2.840.10045.2.1", "ecPublicKey",
        "1.3.132.0.34", "secp384r1",
        "2.5.4.5", "serialNumber",
        "1.2.840.10045.4.3.3", "ecdsa-with-SHA384");

    static KeyPair ecKeys(String curve) throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec(curve));
        return kpg.generateKeyPair();
    }

    static X509CertificateHolder issue(X500Name issuer, PrivateKey caKey,
            X500Name subject, PublicKey key, boolean ca, String dns)
            throws IOException, OperatorCreationException {
        long now = System.currentTimeMillis();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(issuer,
            new BigInteger(64, new SecureRandom()), new Date(now - 60_000),
            new Date(now + 30L * 86_400_000), subject, key)
            .addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        if (dns != null) {
            b.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, dns)));
        }
        return b.build(new JcaContentSignerBuilder("SHA384withECDSA").build(caKey));
    }

    static byte[] certsOnly(X509CertificateHolder... certs) throws IOException {
        try {                                 // a SignedData with no signers
            CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
            gen.addCertificates(new CollectionStore<>(List.of(certs)));
            return gen.generate(new CMSAbsentContent()).getEncoded();
        } catch (CMSException e) {
            throw new IOException(e);
        }
    }

    static void reply(HttpExchange ex, String type, byte[] der) throws IOException {
        byte[] body = Base64.getMimeEncoder().encode(der);
        ex.getResponseHeaders().add("Content-Type", type);
        ex.getResponseHeaders().add("Content-Transfer-Encoding", "base64");
        ex.sendResponseHeaders(200, body.length);
        ex.getResponseBody().write(body);
        ex.close();
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair caKeys = ecKeys("secp384r1");
        X500Name caName = new X500Name("CN=Demo EST CA");
        X509CertificateHolder caCert = issue(caName, caKeys.getPrivate(), caName,
            caKeys.getPublic(), true, null);
        KeyPair tlsKeys = ecKeys("secp256r1");
        X509CertificateHolder tlsCert = issue(caName, caKeys.getPrivate(),
            new X500Name("CN=localhost"), tlsKeys.getPublic(), false, "localhost");
        JcaX509CertificateConverter conv = new JcaX509CertificateConverter();
        X509Certificate caX509 = conv.getCertificate(caCert);

        // The server: TLS with its own key, and three EST operations
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("tls", tlsKeys.getPrivate(), PASSWORD,
            new X509Certificate[] { conv.getCertificate(tlsCert), caX509 });
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(ks, PASSWORD);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(kmf.getKeyManagers(), null, null);
        HttpsServer server = HttpsServer.create(
            new InetSocketAddress("localhost", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls));

        byte[] caCerts = certsOnly(caCert);
        byte[] csrAttrs = Base64.getDecoder().decode(CSR_ATTRS);
        server.createContext(EST + "cacerts",
            ex -> reply(ex, "application/pkcs7-mime", caCerts));
        server.createContext(EST + "csrattrs",
            ex -> reply(ex, "application/csrattrs", csrAttrs));
        server.createContext(EST + "simpleenroll", ex -> {
            String basic = "Basic " + Base64.getEncoder().encodeToString(
                (USER + ":" + new String(PASSWORD)).getBytes(StandardCharsets.UTF_8));
            String sent = ex.getRequestHeaders().getFirst("Authorization");
            if (sent == null || !MessageDigest.isEqual(basic.getBytes(
                    StandardCharsets.UTF_8), sent.getBytes(StandardCharsets.UTF_8))) {
                ex.getResponseHeaders()
                    .add("WWW-Authenticate", "Basic realm=\"est\"");
                ex.sendResponseHeaders(401, -1);
                ex.close();
                return;
            }
            try {
                byte[] body = ex.getRequestBody().readAllBytes();
                JcaPKCS10CertificationRequest csr = new JcaPKCS10CertificationRequest(
                    Base64.getMimeDecoder().decode(body));
                boolean pop = csr.isSignatureValid(
                    new JcaContentVerifierProviderBuilder()
                        .build(csr.getSubjectPublicKeyInfo()));
                IO.println("server: " + ((HttpsExchange) ex).getSSLSession()
                    .getProtocol() + ", " + USER + " asks for " + csr.getSubject()
                    + ", signature " + pop);
                RDN[] cn = csr.getSubject().getRDNs(BCStyle.CN);
                if (!pop || cn.length != 1
                        || !USER.equals(cn[0].getFirst().getValue().toString())) {
                    ex.sendResponseHeaders(403, -1);     // no proof, or not its name
                    ex.close();
                    return;
                }
                X509CertificateHolder cert = issue(caName, caKeys.getPrivate(),
                    csr.getSubject(), csr.getPublicKey(), false, null);
                reply(ex, "application/pkcs7-mime; smime-type=certs-only",
                    certsOnly(cert));
            } catch (GeneralSecurityException | OperatorCreationException
                    | PKCSException e) {
                throw new IOException(e);
            }
        });
        server.start();
        try {
            client("localhost:" + server.getAddress().getPort(), caX509);
        } finally {
            server.stop(0);
        }
    }

    static void client(String url, X509Certificate caX509) throws Exception {
        // The client trusts the CA, whose certificate it got out of band
        X509TrustManager[] trust = JcaJceUtils.getCertPathTrustManager(
            Set.of(new TrustAnchor(caX509, null)), null);
        ESTService est = new JsseESTServiceBuilder(url, trust).build();

        CACertsResponse cacerts = est.getCACerts();
        for (X509CertificateHolder c
                : cacerts.getCertificateStore().getMatches(null)) {
            IO.println("cacerts:      " + c.getSubject());
        }

        CsrAttrs attrs = CsrAttrs.getInstance(
            est.getCSRAttributes().getAttributesResponse().getEncoded());
        String curve = null, sigAlg = null;
        for (AttrOrOID a : attrs.getAttrOrOIDs()) {
            if (a.isOid()) {                      // an OID alone: a requirement
                String oid = a.getOid().getId();
                IO.println("csrattrs:     " + NAMES.get(oid));
                if (oid.equals("1.2.840.10045.4.3.3")) {
                    sigAlg = "SHA384withECDSA";
                }
            } else {                              // an attribute with values
                Attribute at = a.getAttribute();
                curve = at.getAttributeValues()[0].toString();
                String type = at.getAttrType().getId();
                IO.println("csrattrs:     " + NAMES.get(type) + " on "
                    + NAMES.get(curve));
            }
        }

        KeyPair device = ecKeys(curve);
        PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(
            new X500Name("CN=" + USER + ", SERIALNUMBER=SN-0042"), device.getPublic())
            .build(new JcaContentSignerBuilder(sigAlg).build(device.getPrivate()));
        IO.println("client CSR:   " + csr.getSubject() + ", " + sigAlg
            + ", no challengePassword");

        try {
            est.simpleEnroll(false, csr,
                new JcaHttpAuthBuilder(USER, "guess".toCharArray()).build());
        } catch (ESTException e) {
            IO.println("wrong password: HTTP " + e.getStatusCode());
        }
        try {
            est.simpleEnroll(false, new JcaPKCS10CertificationRequestBuilder(
                new X500Name("CN=device-18"), device.getPublic())
                .build(new JcaContentSignerBuilder(sigAlg).build(device.getPrivate())),
                new JcaHttpAuthBuilder(USER, PASSWORD).build());
        } catch (ESTException e) {
            IO.println("another name:   HTTP " + e.getStatusCode());
        }

        EnrollmentResponse r = est.simpleEnroll(false, csr,
            new JcaHttpAuthBuilder(USER, PASSWORD).build());
        Store<X509CertificateHolder> issued = r.getStore();
        X509CertificateHolder holder = issued.getMatches(null).iterator().next();
        new JcaX509CertificateConverter().getCertificate(holder)
            .verify(caX509.getPublicKey());
        IO.println("enrolled:     " + r.isCompleted() + ", "
            + holder.getSubject() + ", issued by " + holder.getIssuer());
    }
}
