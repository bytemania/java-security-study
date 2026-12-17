package com.crypto.asn1.pq;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Inspects the ASN.1 encodings of post-quantum keys and checks RFC 9881. */
public class PqKeyFormats {
    // RFC 9881, Appendix C.1.1.1: ML-DSA-44 private key, seed format,
    // seed 000102...1e1f
    static final String RFC_SEED_KEY = "MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAABAgMEBQ"
            + "YHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    // SHA-256 of the DER public key of RFC 9881, Appendix C.2 (ML-DSA-44)
    static final String RFC_PUB_SHA256 =
            "837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be";

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        describe("JDK", KeyPairGenerator.getInstance("ML-DSA-65", "SUN"));
        describe("BC", KeyPairGenerator.getInstance("ML-DSA-65", "BC"));
        describe("JDK", KeyPairGenerator.getInstance("ML-KEM-768", "SunJCE"));
        describe("BC", KeyPairGenerator.getInstance("ML-KEM-768", "BC"));

        // Test vector: the seed-format key of RFC 9881 gives its public key
        PKCS8EncodedKeySpec spec =
                new PKCS8EncodedKeySpec(Base64.getDecoder().decode(RFC_SEED_KEY));
        PrivateKey bcKey =
                KeyFactory.getInstance("ML-DSA", "BC").generatePrivate(spec);
        PublicKey pub = ((MLDSAPrivateKey) bcKey).getPublicKey();
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
        IO.println("RFC 9881 public key matches: "
                + HexFormat.of().formatHex(hash).equals(RFC_PUB_SHA256));

        // The JDK reads the same seed-format key; BC verifies its signature
        PrivateKey jdkKey =
                KeyFactory.getInstance("ML-DSA", "SUN").generatePrivate(spec);
        byte[] msg = "post-quantum".getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance("ML-DSA", "SUN");
        signer.initSign(jdkKey);
        signer.update(msg);
        byte[] sig = signer.sign();
        Signature verifier = Signature.getInstance("ML-DSA", "BC");
        verifier.initVerify(pub);
        verifier.update(msg);
        IO.println("JDK signature verified by BC: " + verifier.verify(sig));
    }

    static void describe(String who, KeyPairGenerator kpg) throws Exception {
        KeyPair kp = kpg.generateKeyPair();
        byte[] spkiDer = kp.getPublic().getEncoded();
        byte[] pkcs8Der = kp.getPrivate().getEncoded();
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(spkiDer);
        PrivateKeyInfo info = PrivateKeyInfo.getInstance(pkcs8Der);

        IO.println("%s %s, OID %s, parameters %s".formatted(who, kpg.getAlgorithm(),
                spki.getAlgorithm().getAlgorithm(),
                spki.getAlgorithm().getParameters() == null ? "absent" : "present"));
        IO.println("  public key:  %d bytes, SubjectPublicKeyInfo %d bytes".formatted(
                spki.getPublicKeyData().getOctets().length, spkiDer.length));

        // The OCTET STRING privateKey holds a CHOICE, told apart by its tag
        ASN1Primitive key = info.parsePrivateKey().toASN1Primitive();
        String form;
        if (key instanceof ASN1TaggedObject tagged) {
            int n = ASN1OctetString.getInstance(tagged, false).getOctets().length;
            form = "seed [0], " + n + "-byte seed";
        } else if (key instanceof ASN1Sequence both) {
            int seed = octets(both, 0).length;
            int exp = octets(both, 1).length;
            form = "both, " + seed + "-byte seed and " + exp + "-byte expanded key";
        } else {
            int n = ASN1OctetString.getInstance(key).getOctets().length;
            form = "expandedKey, " + n + " bytes";
        }
        IO.println("  private key: %s; PKCS#8 %d bytes".formatted(
                form, pkcs8Der.length));
    }

    static byte[] octets(ASN1Sequence seq, int index) {
        return ASN1OctetString.getInstance(seq.getObjectAt(index)).getOctets();
    }
}
