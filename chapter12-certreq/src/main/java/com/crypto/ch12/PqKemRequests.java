package com.crypto.ch12;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Arrays;
import java.util.Date;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cmp.CertConfirmContent;
import org.bouncycastle.asn1.cmp.CertRepMessage;
import org.bouncycastle.asn1.cmp.CertStatus;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.crmf.SubsequentMessage;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.IssuerAndSerialNumber;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.PrivateKeyPossessionStatement;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.X509AttributeIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.cmp.CertificateConfirmationContent;
import org.bouncycastle.cert.cmp.CertificateConfirmationContentBuilder;
import org.bouncycastle.cert.crmf.CertificateRepMessage;
import org.bouncycastle.cert.crmf.CertificateRepMessageBuilder;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.CertificateResponse;
import org.bouncycastle.cert.crmf.CertificateResponseBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEMEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;

/** Certificates for an ML-KEM key: RFC 9883 in PKCS#10, and RFC 9810's encrCert. */
class PqKemRequests {

    static final X500Name CA = new X500Name("CN=Demo PQ CA");
    static final X500Name ALICE = new X500Name("CN=Alice,O=Example");

    static SubjectPublicKeyInfo spki(KeyPair kp) {
        return SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
    }

    static X509CertificateHolder issue(PrivateKey caKey, X500Name subject,
            SubjectPublicKeyInfo key, int usage) throws Exception {
        long now = System.currentTimeMillis();
        X509v3CertificateBuilder b = new X509v3CertificateBuilder(CA,
            new BigInteger(64, new SecureRandom()), new Date(now),
            new Date(now + 365 * 86_400_000L), subject, key)
            .addExtension(Extension.keyUsage, true, new KeyUsage(usage));
        return b.build(new JcaContentSignerBuilder("ML-DSA-65").build(caKey));
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair ca = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        X509CertificateHolder caCert = issue(ca.getPrivate(), CA, spki(ca),
            KeyUsage.keyCertSign);
        KeyPair sig = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        X509CertificateHolder sigCert = issue(ca.getPrivate(), ALICE, spki(sig),
            KeyUsage.digitalSignature);           // Alice's earlier certificate
        KeyPair kem = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder()
            .build();
        JcaContentVerifierProviderBuilder verifiers =
            new JcaContentVerifierProviderBuilder();

        // 1. PKCS#10 for the ML-KEM key, signed with the ML-DSA key (RFC 9883)
        PKCS10CertificationRequest csr = new PKCS10CertificationRequestBuilder(
                ALICE, spki(kem))
            .addAttribute(X509AttributeIdentifiers.id_at_statementOfPossession,
                new PrivateKeyPossessionStatement(new IssuerAndSerialNumber(
                    sigCert.getIssuer(), sigCert.getSerialNumber()),
                    sigCert.toASN1Structure()))
            .build(new JcaContentSignerBuilder("ML-DSA-65").build(sig.getPrivate()));
        IO.println("PKCS#10:   " + csr.getEncoded().length + " bytes, key "
            + new DefaultAlgorithmNameFinder().getAlgorithmName(
                csr.getSubjectPublicKeyInfo().getAlgorithm()));
        try {
            csr.isSignatureValid(verifiers.build(csr.getSubjectPublicKeyInfo()));
        } catch (Exception e) {
            IO.println("  verify with the ML-KEM key: impossible ("
                + e.getClass().getSimpleName() + ")");
        }
        var sop = csr.getAttributes(
            X509AttributeIdentifiers.id_at_statementOfPossession)[0];
        PrivateKeyPossessionStatement stmt = PrivateKeyPossessionStatement
            .getInstance(sop.getAttrValues().getObjectAt(0));
        X509CertificateHolder signer = new X509CertificateHolder(stmt.getCert());
        IO.println("  statement: signer " + signer.getSubject()
            + ", issued by " + stmt.getSigner().getName());
        IO.println("  signer certificate valid " + signer.isSignatureValid(
                verifiers.build(caCert)) + ", same subject "
            + signer.getSubject().equals(csr.getSubject()));
        IO.println("  CSR signature with the signer's key "
            + csr.isSignatureValid(verifiers.build(signer)));

        // 2. CRMF with indirect POP: the CA encrypts the certificate (RFC 9810)
        CertificateRequestMessage req = new JcaCertificateRequestMessageBuilder(
                BigInteger.valueOf(7))
            .setSubject(new X500Principal("CN=Alice, O=Example"))
            .setPublicKey(kem.getPublic())
            .setProofOfPossessionSubsequentMessage(SubsequentMessage.encrCert)
            .build();
        IO.println("CRMF:      " + req.getEncoded().length
            + " bytes, POP type " + req.getProofOfPossessionType()
            + " (keyEncipherment), encrCert");

        X509CertificateHolder kemCert = issue(ca.getPrivate(),
            req.getCertTemplate().getSubject(), req.getCertTemplate().getPublicKey(),
            KeyUsage.keyEncipherment);
        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKEMRecipientInfoGenerator(
            new JcaX509CertificateConverter().getCertificate(kemCert),
            CMSAlgorithm.AES256_WRAP));
        CMSEnvelopedData env = gen.generate(
            new CMSProcessableByteArray(kemCert.getEncoded()),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC).build());
        byte[] cp = new CertificateRepMessageBuilder(caCert)
            .addCertificateResponse(new CertificateResponseBuilder(
                new ASN1Integer(7), new PKIStatusInfo(PKIStatus.granted))
                .withCertificate(env).build())
            .build().toASN1Structure().getEncoded();
        IO.println("  CA: certificate sent encrypted, " + cp.length
            + "-byte response");

        // The end entity decapsulates, decrypts and confirms with the hash
        CertificateResponse r = new CertificateRepMessage(
            CertRepMessage.getInstance(cp)).getResponses()[0];
        X509CertificateHolder mine = new X509CertificateHolder(r.getCertificate(
            new JceKEMEnvelopedRecipient(kem.getPrivate())).getX509v3PKCert());
        IO.println("  EE: encrypted " + r.hasEncryptedCertificate()
            + ", decrypted, my key "
            + mine.getSubjectPublicKeyInfo().equals(spki(kem)));
        KeyPair other = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        try {
            r.getCertificate(new JceKEMEnvelopedRecipient(other.getPrivate()));
        } catch (CMSException e) {
            IO.println("  someone else's ML-KEM key: decryption fails ("
                + e.getClass().getSimpleName() + ")");
        }
        // certConf: BC's default omits hashAlg for an ML-DSA certificate
        CertStatus plain = new CertificateConfirmationContentBuilder()
            .addAcceptedCertificate(mine, BigInteger.valueOf(7)).build(digests)
            .toASN1Structure().toCertStatusArray()[0];
        for (String h : new String[] { "SHA-256", "SHA-512", "SHA3-512" }) {
            if (Arrays.equals(plain.getCertHash().getOctets(),
                    MessageDigest.getInstance(h).digest(mine.getEncoded()))) {
                IO.println("  certConf, BC default: hashAlg "
                    + plain.getHashAlg() + ", certHash is " + h);
            }
        }
        // RFC 9810: name the hash (hashAlg) when the signature algorithm does not
        byte[] byHand = MessageDigest.getInstance("SHA-512")
            .digest(mine.getEncoded());
        CertStatus status = new CertStatus(byHand, BigInteger.valueOf(7), null,
            new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512));
        CertificateConfirmationContent conf = new CertificateConfirmationContent(
            CertConfirmContent.getInstance(new DERSequence(status)));
        IO.println("  certConf, explicit: hashAlg "
            + status.getHashAlg().getAlgorithm() + " (SHA-512), "
            + conf.toASN1Structure().getEncoded().length + " bytes");
        IO.println("  CA: certHash matches, POP proven "
            + conf.getStatusMessages()[0].isVerified(kemCert, digests));
    }
}
