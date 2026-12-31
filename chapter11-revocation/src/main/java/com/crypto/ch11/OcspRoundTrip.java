package com.crypto.ch11;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPReqBuilder;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.Req;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/** An OCSP request, a delegated responder, and the checks of a client. */
class OcspRoundTrip {

    static final Instant NOW = Instant.now();
    static final X500Name CA = new X500Name("C=PT,O=Crypto Notes,CN=Notes CA");

    static void main() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
        KeyPair caKeys = kpg.generateKeyPair();
        KeyPair ocspKeys = kpg.generateKeyPair();
        X509Certificate ca = issue(CA, BigInteger.ONE, caKeys.getPublic(),
            caKeys.getPrivate(), false);
        // the CA delegates OCSP signing to a key of its own
        X509Certificate responder = issue(
            new X500Name("C=PT,O=Crypto Notes,CN=Notes OCSP"), BigInteger.TWO,
            ocspKeys.getPublic(), caKeys.getPrivate(), true);

        // the client asks about three serial numbers, hashed with SHA-256
        DigestCalculator sha256 = new JcaDigestCalculatorProviderBuilder().build()
            .get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));
        X509CertificateHolder caHolder = new JcaX509CertificateHolder(ca);
        OCSPReqBuilder rb = new OCSPReqBuilder();
        for (long serial : new long[] {2001, 2002, 2003}) {
            rb.addRequest(new CertificateID(sha256, caHolder,
                BigInteger.valueOf(serial)));
        }
        byte[] nonce = new byte[32];                 // RFC 9654: 32 octets
        new SecureRandom().nextBytes(nonce);
        // extnValue holds the DER of Nonce ::= OCTET STRING, so two wrappings
        rb.setRequestExtensions(new Extensions(new Extension(
            OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false,
            new DEROctetString(nonce).getEncoded())));
        byte[] request = rb.build().getEncoded();

        // the CertID by hand: digests of the issuer's name and of its key
        CertificateID id = new OCSPReq(request).getRequestList()[0].getCertID();
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] nameHash = md.digest(ca.getSubjectX500Principal().getEncoded());
        byte[] keyHash = md.digest(SubjectPublicKeyInfo.getInstance(
            ca.getPublicKey().getEncoded()).getPublicKeyData().getBytes());
        IO.println("request        : " + request.length + " bytes, "
            + "3 CertIDs, nonce of 32 bytes");
        IO.println("issuerNameHash : " + hex(nameHash, 8)
            + "... by hand = in CertID: "
            + Arrays.equals(nameHash, id.getIssuerNameHash()));
        IO.println("issuerKeyHash  : " + hex(keyHash, 8)
            + "... by hand = in CertID: "
            + Arrays.equals(keyHash, id.getIssuerKeyHash()));

        byte[] response = respond(request, responder, ocspKeys.getPrivate());
        IO.println("response       : " + response.length
            + " bytes, with the responder's certificate");

        // the client: status, responder certificate, signature, nonce
        OCSPResp resp = new OCSPResp(response);
        IO.println("responseStatus : " + resp.getStatus()
            + " (successful)");
        BasicOCSPResp basic = (BasicOCSPResp) resp.getResponseObject();
        X509CertificateHolder rCert = basic.getCerts()[0];
        boolean issuedByCa = rCert.isSignatureValid(
            new JcaContentVerifierProviderBuilder().build(ca.getPublicKey()));
        boolean ocspSigning = ExtendedKeyUsage.fromExtensions(rCert.getExtensions())
            .hasKeyPurposeId(KeyPurposeId.id_kp_OCSPSigning);
        Date now = new Date();
        IO.println("responder cert : issued by the CA " + issuedByCa
            + ", OCSPSigning " + ocspSigning + ", in date "
            + rCert.isValidOn(now));
        IO.println("signature      : " + basic.isSignatureValid(
            new JcaContentVerifierProviderBuilder().build(rCert)));
        byte[] echoed = DEROctetString.getInstance(basic.getExtension(
            OCSPObjectIdentifiers.id_pkix_ocsp_nonce).getParsedValue()).getOctets();
        IO.println("nonce echoed   : " + Arrays.equals(nonce, echoed));
        Req[] asked = new OCSPReq(request).getRequestList();
        for (SingleResp r : basic.getResponses()) {
            boolean mine = Arrays.stream(asked)
                .anyMatch(q -> q.getCertID().equals(r.getCertID()));
            boolean current = !now.before(r.getThisUpdate())
                && now.before(r.getNextUpdate());
            Object s = r.getCertStatus();
            String status = s == CertificateStatus.GOOD ? "good"
                : s instanceof RevokedStatus rs ? "revoked, reason "
                    + rs.getRevocationReason()
                : "unknown";
            IO.println("serial " + r.getCertID().getSerialNumber()
                + "    : " + status + ", asked for " + mine + ", current "
                + current + ", valid for "
                + Duration.between(r.getThisUpdate().toInstant(),
                    r.getNextUpdate().toInstant()).toDays() + " days");
        }
    }

    /** The responder: 2001 is good, 2002 revoked, any other serial unknown. */
    static byte[] respond(byte[] der, X509Certificate cert, PrivateKey key)
            throws Exception {
        OCSPReq req = new OCSPReq(der);
        DigestCalculator sha1 = new JcaDigestCalculatorProviderBuilder().build()
            .get(CertificateID.HASH_SHA1);
        BasicOCSPRespBuilder b = new BasicOCSPRespBuilder(SubjectPublicKeyInfo
            .getInstance(cert.getPublicKey().getEncoded()), sha1);  // byKey
        Extension nonce = req.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
        if (nonce != null) {
            b.setResponseExtensions(new Extensions(nonce));
        }
        Date next = Date.from(NOW.plus(Duration.ofDays(4)));
        for (Req r : req.getRequestList()) {
            CertificateID id = r.getCertID();
            CertificateStatus status = switch (id.getSerialNumber().intValue()) {
                case 2001 -> CertificateStatus.GOOD;
                case 2002 -> new RevokedStatus(Date.from(NOW),
                    CRLReason.keyCompromise);
                default -> new UnknownStatus();
            };
            b.addResponse(id, status, Date.from(NOW), next);
        }
        BasicOCSPResp basic = b.build(
            new JcaContentSignerBuilder("SHA256withECDSA").build(key),
            new X509CertificateHolder[] {new JcaX509CertificateHolder(cert)},
            Date.from(NOW));
        return new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basic)
            .getEncoded();
    }

    /** The CA (self-signed) or a responder certificate signed by the CA. */
    static X509Certificate issue(X500Name subject, BigInteger serial,
            PublicKey key, PrivateKey caKey, boolean ocsp) throws Exception {
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(CA, serial,
            Date.from(NOW.minus(Duration.ofMinutes(1))),
            Date.from(NOW.plus(Duration.ofDays(ocsp ? 30 : 3650))), subject, key);
        b.addExtension(Extension.basicConstraints, true,
            new BasicConstraints(!ocsp));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(ocsp
            ? KeyUsage.digitalSignature : KeyUsage.keyCertSign | KeyUsage.cRLSign));
        if (ocsp) {
            b.addExtension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning));
            // the responder's own certificate is not checked for revocation
            b.addExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nocheck, false,
                DERNull.INSTANCE);
        }
        return new JcaX509CertificateConverter().getCertificate(b.build(
            new JcaContentSignerBuilder("SHA256withECDSA").build(caKey)));
    }

    static String hex(byte[] b, int n) {
        return HexFormat.of().formatHex(b, 0, n);
    }
}
