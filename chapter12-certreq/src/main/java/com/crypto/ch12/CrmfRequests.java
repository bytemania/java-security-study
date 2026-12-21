package com.crypto.ch12;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.util.List;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.cmp.PBMParameter;
import org.bouncycastle.asn1.crmf.CRMFObjectIdentifiers;
import org.bouncycastle.asn1.crmf.POPOSigningKey;
import org.bouncycastle.asn1.crmf.ProofOfPossession;
import org.bouncycastle.asn1.crmf.SubsequentMessage;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.RegTokenControl;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessage;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

/** CRMF (RFC 4211) requests with the four kinds of proof of possession. */
class CrmfRequests {

    static final char[] PASSWORD = "S3cret-from-the-RA".toCharArray();
    static final String[] POP = { "raVerified", "signature", "keyEncipherment",
        "keyAgreement" };

    static KeyPair keys(String alg) throws Exception {
        return KeyPairGenerator.getInstance(alg).generateKeyPair();
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        X500Principal alice = new X500Principal("CN=Alice, O=Example");
        KeyPair sig1 = keys("EC"), sig2 = keys("EC");
        KeyPair enc = keys("RSA"), agree = keys("X25519");
        JcaContentSignerBuilder ecdsa =
            new JcaContentSignerBuilder("SHA256withECDSA");

        // RFC 9045 parameters: SHA-256, HMAC-SHA256 and at least 10,000 iterations
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        PKMACBuilder pkmac = new PKMACBuilder(new JcePKMACValuesCalculator())
            .setParameters(new PBMParameter(salt,
                new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), 10_000,
                new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256)));

        // The end entity: four requests, each with its own certReqId
        List<byte[]> requests = List.of(
            new JcaCertificateRequestMessageBuilder(BigInteger.valueOf(1))
                .setSubject(alice).setPublicKey(sig1.getPublic())
                .addControl(new RegTokenControl("RT-7741-QX"))
                .setProofOfPossessionSigningKeySigner(ecdsa.build(sig1.getPrivate()))
                .build().getEncoded(),
            new JcaCertificateRequestMessageBuilder(BigInteger.valueOf(2))
                .setPublicKey(sig2.getPublic())   // no subject: the MAC names it
                .setAuthInfoPKMAC(pkmac, PASSWORD)
                .setProofOfPossessionSigningKeySigner(ecdsa.build(sig2.getPrivate()))
                .build().getEncoded(),
            new JcaCertificateRequestMessageBuilder(BigInteger.valueOf(3))
                .setSubject(alice).setPublicKey(enc.getPublic())
                .setProofOfPossessionSubsequentMessage(SubsequentMessage.encrCert)
                .build().getEncoded(),
            new JcaCertificateRequestMessageBuilder(BigInteger.valueOf(4))
                .setSubject(alice).setPublicKey(agree.getPublic())
                .setProofOfPossessionSubsequentMessage(
                    ProofOfPossession.TYPE_KEY_AGREEMENT, SubsequentMessage.encrCert)
                .build().getEncoded());

        // The RA: parse each request and check what it can check now
        for (byte[] der : requests) {
            JcaCertificateRequestMessage m = new JcaCertificateRequestMessage(der);
            X500Principal subject = m.getSubjectX500Principal();
            IO.println("request " + m.getCertReqId().getValue() + ": "
                + der.length + " bytes, " + m.getPublicKey().getAlgorithm() + " key, "
                + (subject == null ? "no subject" : subject.getName())
                + ", POP " + POP[m.getProofOfPossessionType()]);
            if (m.hasControl(CRMFObjectIdentifiers.id_regCtrl_regToken)) {
                IO.println("  regToken            "
                    + m.getControlValue(CRMFObjectIdentifiers.id_regCtrl_regToken));
            }
            int type = m.getProofOfPossessionType();
            if (type != CertificateRequestMessage.popSigningKey) {
                IO.println("  POP comes later     the CA must send the "
                    + "certificate encrypted (encrCert)");
                continue;
            }
            ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder()
                .build(m.getPublicKey());
            if (!m.hasSigningKeyProofOfPossessionWithPKMAC()) {
                IO.println("  signature valid     "
                    + m.isValidSigningKeyPOP(verifier));
                continue;
            }
            POPOSigningKey pop = POPOSigningKey.getInstance(
                m.toASN1Structure().getPop().getObject());
            PBMParameter p = PBMParameter.getInstance(
                pop.getPoposkInput().getPublicKeyMAC().getAlgId().getParameters());
            DefaultAlgorithmNameFinder names = new DefaultAlgorithmNameFinder();
            IO.println("  PKMAC parameters    owf "
                + names.getAlgorithmName(p.getOwf().getAlgorithm()) + ", mac "
                + (p.getMac().getAlgorithm().equals(
                    PKCSObjectIdentifiers.id_hmacWithSHA256) ? "HMAC-SHA256" : "?")
                + ", "
                + p.getIterationCount().getValue() + " iterations");
            PKMACBuilder check = new PKMACBuilder(new JcePKMACValuesCalculator());
            IO.println("  valid, password     "
                + m.isValidSigningKeyPOP(verifier, check, PASSWORD));
            IO.println("  valid, wrong one    "
                + m.isValidSigningKeyPOP(verifier, check, "guess".toCharArray()));
        }
    }
}
