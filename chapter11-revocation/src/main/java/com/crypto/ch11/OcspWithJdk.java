package com.crypto.ch11;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.PKIXRevocationChecker.Option;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Set;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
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

/** The JDK's own OCSP client, asking a small responder on localhost. */
class OcspWithJdk {

    static final Instant NOW = Instant.now();
    static final X500Name CA = new X500Name("C=PT,O=Crypto Notes,CN=Notes CA");
    static X509Certificate ca;
    static PrivateKey caKey;

    static void main() throws Exception {
        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext("/", OcspWithJdk::answer);
        http.start();
        String url = "http://127.0.0.1:" + http.getAddress().getPort() + "/";

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
        KeyPair caKeys = kpg.generateKeyPair();
        caKey = caKeys.getPrivate();
        ca = issue(CA, 1, caKeys, null);
        X509Certificate good = issue(new X500Name("CN=good.example.com"), 3001,
            kpg.generateKeyPair(), url);
        X509Certificate revoked = issue(new X500Name("CN=bad.example.com"), 3002,
            kpg.generateKeyPair(), url);

        // the checker: OCSP only (no fallback to CRLs), at the URL in the AIA
        CertPathValidator v = CertPathValidator.getInstance("PKIX");
        PKIXRevocationChecker rc = (PKIXRevocationChecker) v.getRevocationChecker();
        rc.setOptions(Set.of(Option.NO_FALLBACK));
        check("good    ", v, rc, good);
        check("revoked ", v, rc, revoked);
        System.setProperty("jdk.security.certpath.ocspNonce", "true");
        check("w/ nonce", v, rc, good);

        http.stop(0);                                  // the responder is down
        check("down    ", v, rc, good);
        rc.setOptions(Set.of(Option.NO_FALLBACK, Option.SOFT_FAIL));
        check("soft    ", v, rc, good);
        IO.println("soft-fail exceptions: " + rc.getSoftFailExceptions()
            .stream().map(e -> e.getClass().getSimpleName()).toList());
    }

    static void check(String label, CertPathValidator v, PKIXRevocationChecker rc,
            X509Certificate leaf) throws Exception {
        PKIXParameters p = new PKIXParameters(Set.of(new TrustAnchor(ca, null)));
        p.addCertPathChecker(rc);   // revocation now goes through this checker
        try {
            v.validate(CertificateFactory.getInstance("X.509")
                .generateCertPath(List.of(leaf)), p);
            IO.println(label + ": valid");
        } catch (CertPathValidatorException e) {
            IO.println(label + ": rejected, " + e.getReason() + "\n  "
                + e.getMessage().replaceAll(", revocation date.*", ""));
        }
    }

    /** The responder: 3002 is revoked, everything else is good. */
    static void answer(HttpExchange ex) throws java.io.IOException {
        try (ex) {
            boolean get = ex.getRequestMethod().equals("GET");
            byte[] der = get
                ? Base64.getDecoder().decode(URLDecoder.decode(ex.getRequestURI()
                    .getRawPath().substring(1), StandardCharsets.US_ASCII))
                : ex.getRequestBody().readAllBytes();
            OCSPReq req = new OCSPReq(der);
            Extension nonce =
                req.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
            IO.println("  responder: " + ex.getRequestMethod() + ", "
                + der.length + " bytes, nonce " + (nonce == null ? "none"
                : ASN1OctetString.getInstance(nonce.getParsedValue())
                    .getOctets().length + " bytes"));
            BasicOCSPRespBuilder b = new BasicOCSPRespBuilder(
                SubjectPublicKeyInfo.getInstance(ca.getPublicKey().getEncoded()),
                new JcaDigestCalculatorProviderBuilder().build()
                    .get(CertificateID.HASH_SHA1));
            if (nonce != null) {
                b.setResponseExtensions(new Extensions(nonce));
            }
            for (Req r : req.getRequestList()) {
                CertificateID id = r.getCertID();
                b.addResponse(id, id.getSerialNumber().intValue() == 3002
                    ? new RevokedStatus(Date.from(NOW), CRLReason.keyCompromise)
                    : CertificateStatus.GOOD,
                    new Date(), Date.from(NOW.plus(Duration.ofDays(4))));
            }
            byte[] out = new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL,
                b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(caKey),
                    null, new Date())).getEncoded();
            ex.getResponseHeaders().set("Content-Type",
                "application/ocsp-response");
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
        } catch (Exception e) {
            throw new java.io.IOException(e);
        }
    }

    /** The CA (no URL) or a server certificate with the responder's URL. */
    static X509Certificate issue(X500Name subject, long serial, KeyPair keys,
            String ocspUrl) throws Exception {
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(CA,
            BigInteger.valueOf(serial), Date.from(NOW.minus(Duration.ofMinutes(1))),
            Date.from(NOW.plus(Duration.ofDays(90))), subject, keys.getPublic());
        b.addExtension(Extension.basicConstraints, true,
            new BasicConstraints(ocspUrl == null));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(ocspUrl == null
            ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        if (ocspUrl != null) {
            b.addExtension(Extension.authorityInfoAccess, false,
                new AuthorityInformationAccess(new AccessDescription(
                    AccessDescription.id_ad_ocsp,
                    new GeneralName(GeneralName.uniformResourceIdentifier,
                        ocspUrl))));
        }
        X509CertificateHolder h = b.build(   // every certificate: the CA's key
            new JcaContentSignerBuilder("SHA256withECDSA").build(caKey));
        return new JcaX509CertificateConverter().getCertificate(h);
    }
}
