package com.crypto.ch12;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Date;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.crmf.CertTemplate;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.cmp.CertificateConfirmationContent;
import org.bouncycastle.cert.cmp.CertificateConfirmationContentBuilder;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessageBuilder;
import org.bouncycastle.cert.crmf.CertificateRepMessage;
import org.bouncycastle.cert.crmf.CertificateRepMessageBuilder;
import org.bouncycastle.cert.crmf.CertificateReqMessages;
import org.bouncycastle.cert.crmf.CertificateReqMessagesBuilder;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.CertificateResponse;
import org.bouncycastle.cert.crmf.CertificateResponseBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.MacCalculator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcePBMac1CalculatorBuilder;
import org.bouncycastle.pkcs.jcajce.JcePBMac1CalculatorProviderBuilder;

/** One CMP (RFC 9810) enrolment: ir, ip, certConf, pkiConf, protected by PBMAC1. */
class CmpExchange {

    static final char[] SECRET = "9F3K-initial-auth-secret".toCharArray();
    static final GeneralName EE = new GeneralName(new X500Name("CN=Alice,O=Example"));
    static final GeneralName CA = new GeneralName(new X500Name("CN=Demo CA"));
    static final SecureRandom RANDOM = new SecureRandom();

    static byte[] nonce() {
        byte[] n = new byte[16];
        RANDOM.nextBytes(n);
        return n;
    }

    static MacCalculator pbmac1(char[] secret) throws Exception {
        return new JcePBMac1CalculatorBuilder("HmacSHA256", 256)
            .setPrf(JcePBMac1CalculatorBuilder.PRF_SHA256)
            .setIterationCount(10_000).build(secret);
    }

    static ProtectedPKIMessage receive(String name, byte[] der) throws Exception {
        ProtectedPKIMessage m = new ProtectedPKIMessage(new GeneralPKIMessage(der));
        // hasPasswordBasedMacProtection() is false for PBMAC1 in BC 1.87
        boolean pbmac1 = m.getProtectionAlgorithm().getAlgorithm()
            .equals(PKCSObjectIdentifiers.id_PBMAC1);
        boolean ok = pbmac1 && m.verify(
            new JcePBMac1CalculatorProviderBuilder().build(), SECRET);
        IO.println("%-9s %4d bytes, body %2d, PBMAC1 %b, MAC valid %b".formatted(
            name, der.length, m.getBody().getType(), pbmac1, ok));
        return m;
    }

    static byte[] ir(byte[] tid, byte[] nonce, CertificateReqMessages reqs,
            char[] secret) throws Exception {
        return new ProtectedPKIMessageBuilder(EE, CA)
            .setTransactionID(tid).setSenderNonce(nonce).setMessageTime(new Date())
            .setSenderKID("ref-0017".getBytes())  // tells the CA which secret
            .setBody(PKIBody.TYPE_INIT_REQ, reqs)
            .build(pbmac1(secret)).toASN1Structure().getEncoded();
    }

    static X509CertificateHolder certificate(X500Name issuer, PrivateKey caKey,
            X500Name subject, SubjectPublicKeyInfo key, boolean ca) throws Exception {
        long now = System.currentTimeMillis();
        X509v3CertificateBuilder b = new X509v3CertificateBuilder(issuer,
            new BigInteger(64, RANDOM), new Date(now),
            new Date(now + 90 * 86_400_000L), subject, key)
            .addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        return b.build(new JcaContentSignerBuilder("SHA384withECDSA").build(caKey));
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair caKeys = kpg.generateKeyPair();
        X500Name caName = X500Name.getInstance(CA.getName());
        X509CertificateHolder caCert = certificate(caName, caKeys.getPrivate(),
            caName, SubjectPublicKeyInfo.getInstance(caKeys.getPublic().getEncoded()),
            true);
        DigestCalculatorProvider digests =
            new JcaDigestCalculatorProviderBuilder().build();

        // End entity: a new key and an initialization request (ir)
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair ee = kpg.generateKeyPair();
        CertificateReqMessagesBuilder reqs = new CertificateReqMessagesBuilder();
        reqs.addRequest(new JcaCertificateRequestMessageBuilder(BigInteger.ONE)
            .setSubject(new X500Principal("CN=Alice, O=Example"))
            .setPublicKey(ee.getPublic())
            .setProofOfPossessionSigningKeySigner(
                new JcaContentSignerBuilder("SHA256withECDSA").build(ee.getPrivate()))
            .build());
        byte[] tid = nonce(), n1 = nonce();
        CertificateReqMessages body = reqs.build();
        byte[] irDer = ir(tid, n1, body, SECRET);
        byte[] forged = ir(tid, n1, body, "guess".toCharArray());

        // CA: check the MAC, then the POP, then issue
        receive("forged ir", forged);
        ProtectedPKIMessage in = receive("ir", irDer);
        CertificateRequestMessage req =
            CertificateReqMessages.fromPKIBody(in.getBody()).getRequests()[0];
        CertTemplate t = req.getCertTemplate();
        IO.println("  CA: POP signature " + req.isValidSigningKeyPOP(
            new JcaContentVerifierProviderBuilder().build(t.getPublicKey())));
        X509CertificateHolder issued = certificate(caName, caKeys.getPrivate(),
            t.getSubject(), t.getPublicKey(), false);
        byte[] n2 = nonce();
        byte[] ipDer = new ProtectedPKIMessageBuilder(CA, EE)
            .setTransactionID(tid).setRecipNonce(n1).setSenderNonce(n2)
            .setBody(PKIBody.TYPE_INIT_REP, new CertificateRepMessageBuilder(caCert)
                .addCertificateResponse(new CertificateResponseBuilder(
                    req.getCertReqId(), new PKIStatusInfo(PKIStatus.granted))
                    .withCertificate(issued).build())
                .build())
            .build(pbmac1(SECRET)).toASN1Structure().getEncoded();

        // End entity: check the reply and confirm the certificate (certConf)
        ProtectedPKIMessage ip = receive("ip", ipDer);
        IO.println("  EE: transactionID " + Arrays.equals(tid,
            ip.getHeader().getTransactionID().getOctets()) + ", recipNonce "
            + Arrays.equals(n1, ip.getHeader().getRecipNonce().getOctets()));
        CertificateRepMessage rep = CertificateRepMessage.fromPKIBody(ip.getBody());
        X509CertificateHolder trusted = rep.getX509Certificates()[0];  // caPubs
        CertificateResponse r = rep.getResponses()[0];
        X509CertificateHolder mine =
            new X509CertificateHolder(r.getCertificate().getX509v3PKCert());
        IO.println("  EE: status " + r.toASN1Structure().getStatus()
            .getStatus() + " (granted), caPubs " + trusted.getSubject()
            + ", certificate valid " + mine.isSignatureValid(
                new JcaContentVerifierProviderBuilder().build(trusted)));
        CertificateConfirmationContent conf =
            new CertificateConfirmationContentBuilder()
                .addAcceptedCertificate(mine, BigInteger.ONE).build(digests);
        byte[] n3 = nonce();
        byte[] confDer = new ProtectedPKIMessageBuilder(EE, CA)
            .setTransactionID(tid).setRecipNonce(n2).setSenderNonce(n3)
            .setBody(PKIBody.TYPE_CERT_CONFIRM, conf)
            .build(pbmac1(SECRET)).toASN1Structure().getEncoded();

        // CA: the hash must match the certificate it issued; then pkiConf
        ProtectedPKIMessage cc = receive("certConf", confDer);
        IO.println("  CA: certHash of " + conf.toASN1Structure()
            .toCertStatusArray()[0].getCertHash().getOctets().length
            + " bytes matches " + CertificateConfirmationContent.fromPKIBody(
                cc.getBody()).getStatusMessages()[0].isVerified(issued, digests));
        byte[] pkiConf = new ProtectedPKIMessageBuilder(CA, EE)
            .setTransactionID(tid).setRecipNonce(n3)
            .setBody(new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE))
            .build(pbmac1(SECRET)).toASN1Structure().getEncoded();
        receive("pkiConf", pkiConf);
    }
}
