package com.crypto.ch10;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** The three forms of an ML-DSA private key, checked against RFC 9881 and stored. */
class PqKeyStore {
    static final char[] PW = "changeit".toCharArray();
    // RFC 9881, Appendix C.1.2.1: ML-DSA-65 with the seed 00 01 02 ... 1f
    static final String SEED_KEY =
        "MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    // SHA-256 of the RFC's expandedKey form (C.1.2.2), both form (C.1.2.3)
    // and public key (C.2)
    static final String EXPANDED =
        "fae10810e47ed4b41851065b40bb60547e816ebf31b0738b4ed4af57337706ec";
    static final String BOTH =
        "5259463f8ec68e21b8c179a7e49dba184fd24280080bd5bb78af94d7a2a0ac81";
    static final String PUBLIC =
        "b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d";

    static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(data));
    }

    /** Re-encodes a key in the form that the security property asks for. */
    static PrivateKey as(KeyFactory kf, String property, PrivateKey key, String form)
            throws Exception {
        Security.setProperty(property, form);
        return (PrivateKey) kf.translateKey(key);
    }

    static byte[] store(PrivateKey key, X509Certificate cert) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("pq", key, PW, new Certificate[] {cert});
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ks.store(out, PW);
        return out.toByteArray();
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        String dsa = "jdk.mldsa.pkcs8.encoding";

        // the JDK: the RFC key in its three forms
        KeyFactory kf = KeyFactory.getInstance("ML-DSA");
        PrivateKey seed = kf.generatePrivate(new PKCS8EncodedKeySpec(
            Base64.getDecoder().decode(SEED_KEY)));
        PrivateKey expanded = as(kf, dsa, seed, "expandedKey");
        PrivateKey both = as(kf, dsa, seed, "both");
        IO.println("JDK seed form        : " + seed.getEncoded().length
            + " bytes");
        IO.println("JDK expandedKey form : " + expanded.getEncoded().length
            + " bytes, as in RFC 9881: "
            + sha256(expanded.getEncoded()).equals(EXPANDED));
        IO.println("JDK both form        : " + both.getEncoded().length
            + " bytes, as in RFC 9881: " + sha256(both.getEncoded()).equals(BOTH));
        IO.println("expandedKey to seed  : "
            + as(kf, dsa, expanded, "seed").getEncoded().length + " bytes");

        // Bouncy Castle: the public key from the seed, and its default form
        MLDSAPrivateKey bc = (MLDSAPrivateKey) KeyFactory.getInstance("ML-DSA", "BC")
            .generatePrivate(new PKCS8EncodedKeySpec(seed.getEncoded()));
        PublicKey pub = bc.getPublicKey();
        IO.println("BC public key        : " + pub.getEncoded().length
            + " bytes, as in RFC 9881: "
            + sha256(pub.getEncoded()).equals(PUBLIC));
        MLDSAPrivateKey fresh = (MLDSAPrivateKey) KeyPairGenerator.getInstance(
            "ML-DSA-65", "BC").generateKeyPair().getPrivate();
        IO.println("BC new key           : " + fresh.getEncoded().length
            + " bytes, seed only " + fresh.getPrivateKey(true).getEncoded().length);

        // a self-signed certificate, then each form in a PKCS12 key store
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(
            new JcaX509v3CertificateBuilder(new X500Name("CN=ML-DSA-65 example"),
                BigInteger.ONE, new Date(), new Date(System.currentTimeMillis()
                    + 86_400_000L), new X500Name("CN=ML-DSA-65 example"), pub)
            .build(new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC")
                .build(bc)));
        for (PrivateKey k : new PrivateKey[] {seed, expanded, both}) {
            String label = "PKCS12, " + k.getEncoded().length + "-byte key";
            IO.println("%-21s: %d bytes".formatted(label, store(k, cert).length));
        }

        // read the seed form back, sign, and verify with the RFC's public key
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(new ByteArrayInputStream(store(seed, cert)), PW);
        Signature s = Signature.getInstance("ML-DSA");
        s.initSign((PrivateKey) ks.getKey("pq", PW));
        s.update("stored".getBytes());
        byte[] sig = s.sign();
        s.initVerify(cert.getPublicKey());
        s.update("stored".getBytes());
        IO.println("stored key signs     : " + s.verify(sig));

        // ML-KEM-768 private keys
        KeyFactory kem = KeyFactory.getInstance("ML-KEM");
        PrivateKey kemKey = KeyPairGenerator.getInstance("ML-KEM-768")
            .generateKeyPair().getPrivate();
        IO.println("ML-KEM-768 (JDK)     : seed " + kemKey.getEncoded().length
            + " bytes, expandedKey " + as(kem, "jdk.mlkem.pkcs8.encoding", kemKey,
                "expandedKey").getEncoded().length + " bytes");
    }
}
