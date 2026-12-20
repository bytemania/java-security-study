package com.crypto.ch10;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Security;
import java.security.cert.Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.Map;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.pkcs.ContentInfo;
import org.bouncycastle.asn1.pkcs.EncryptedData;
import org.bouncycastle.asn1.pkcs.MacData;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS12PfxPdu;
import org.bouncycastle.pkcs.PKCS12SafeBag;
import org.bouncycastle.pkcs.PKCS12SafeBagFactory;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.jcajce.JcePKCS12MacCalculatorBuilderProvider;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder;

/** Opens a PKCS12 file made by the JDK, and checks its MAC by hand. */
class Pkcs12Inside {
    static final char[] PW = "changeit".toCharArray();
    static final Map<String, String> NAMES = Map.ofEntries(
        Map.entry("1.2.840.113549.1.7.1", "data"),
        Map.entry("1.2.840.113549.1.7.6", "encryptedData"),
        Map.entry("1.2.840.113549.1.12.10.1.2", "pkcs8ShroudedKeyBag"),
        Map.entry("1.2.840.113549.1.12.10.1.3", "certBag"),
        Map.entry("1.2.840.113549.1.12.10.1.5", "secretBag"),
        Map.entry("2.16.840.1.101.3.4.2.1", "SHA-256"),
        Map.entry("1.2.840.113549.2.9", "HMAC-SHA256"),
        Map.entry("2.16.840.1.101.3.4.1.42", "AES-256-CBC"));

    static String name(ASN1ObjectIdentifier oid) {
        return NAMES.getOrDefault(oid.getId(), oid.getId());
    }

    /** PBES2 parameters: the key derivation and the cipher. */
    static String pbes2(AlgorithmIdentifier alg) {
        PBES2Parameters p = PBES2Parameters.getInstance(alg.getParameters());
        PBKDF2Params kdf = PBKDF2Params.getInstance(
            p.getKeyDerivationFunc().getParameters());
        return "PBES2: PBKDF2-" + name(kdf.getPrf().getAlgorithm()) + ", "
            + kdf.getIterationCount() + " iterations, "
            + name(p.getEncryptionScheme().getAlgorithm());
    }

    /** The key derivation of RFC 7292, Appendix B.2, for one SHA-256 block. */
    static byte[] pkcs12Kdf(int id, char[] password, byte[] salt, int iterations)
            throws Exception {
        int v = 64;                                    // SHA-256 block size
        byte[] pw = new byte[(password.length + 1) * 2];   // BMPString and 0x0000
        for (int k = 0; k < password.length; k++) {
            pw[2 * k] = (byte) (password[k] >>> 8);
            pw[2 * k + 1] = (byte) password[k];
        }
        int sLen = v * ((salt.length + v - 1) / v);
        int pLen = v * ((pw.length + v - 1) / v);
        byte[] i = new byte[sLen + pLen];              // I = S || P
        for (int k = 0; k < sLen; k++) {
            i[k] = salt[k % salt.length];
        }
        for (int k = 0; k < pLen; k++) {
            i[sLen + k] = pw[k % pw.length];
        }
        byte[] d = new byte[v];
        Arrays.fill(d, (byte) id);                     // D: the purpose, 3 for a MAC
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(d);
        byte[] a = sha.digest(i);                      // A = H^c(D || I)
        for (int r = 1; r < iterations; r++) {
            a = sha.digest(a);
        }
        return a;                                      // 32 bytes: one block
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        Instant now = Instant.now();
        Certificate cert = new JcaX509CertificateConverter().getCertificate(
            new JcaX509v3CertificateBuilder(new X500Name("CN=server"),
                BigInteger.ONE, Date.from(now),
                Date.from(now.plus(Duration.ofDays(365))),
                new X500Name("CN=server"), keys.getPublic())
            .build(new JcaContentSignerBuilder("SHA256withECDSA")
                .build(keys.getPrivate())));
        KeyStore ks = KeyStore.getInstance("PKCS12", "SUN");
        ks.load(null, null);
        KeyStore.PasswordProtection pw = new KeyStore.PasswordProtection(PW);
        ks.setEntry("server", new KeyStore.PrivateKeyEntry(keys.getPrivate(),
            new Certificate[] {cert}), pw);
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        ks.setEntry("aes", new KeyStore.SecretKeyEntry(kg.generateKey()), pw);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ks.store(out, PW);

        // the structure, read with Bouncy Castle
        PKCS12PfxPdu pfx = new PKCS12PfxPdu(out.toByteArray());
        MacData mac = pfx.toASN1Structure().getMacData();
        IO.println("PFX, " + out.size() + " bytes; MAC "
            + name(mac.getMac().getAlgorithmId().getAlgorithm()) + ", "
            + mac.getIterationCount() + " iterations, salt of "
            + mac.getSalt().length + " bytes");
        for (ContentInfo ci : pfx.getContentInfos()) {
            PKCS12SafeBagFactory bags;
            if (ci.getContentType().equals(PKCSObjectIdentifiers.encryptedData)) {
                AlgorithmIdentifier alg = EncryptedData.getInstance(ci.getContent())
                    .getEncryptionAlgorithm();
                IO.println("  encryptedData, " + pbes2(alg));
                bags = new PKCS12SafeBagFactory(ci,
                    new JcePKCSPBEInputDecryptorProviderBuilder().setProvider("BC")
                        .build(PW));
            } else {
                IO.println("  data");
                bags = new PKCS12SafeBagFactory(ci);
            }
            for (PKCS12SafeBag bag : bags.getSafeBags()) {
                String detail = "";
                if (bag.getBagValue() instanceof PKCS8EncryptedPrivateKeyInfo k) {
                    detail = ", " + pbes2(k.getEncryptionAlgorithm());
                }
                IO.println("    " + name(bag.getType()) + detail);
            }
        }

        // the MAC: Bouncy Castle, then by hand
        IO.println("MAC valid (BC)     : " + pfx.isMacValid(
            new JcePKCS12MacCalculatorBuilderProvider().setProvider("BC"), PW));
        byte[] key = pkcs12Kdf(3, PW, mac.getSalt(),
            mac.getIterationCount().intValue());
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] authSafe = ASN1OctetString.getInstance(
            pfx.toASN1Structure().getAuthSafe().getContent()).getOctets();
        IO.println("MAC valid (by hand): " + Arrays.equals(
            hmac.doFinal(authSafe), mac.getMac().getDigest()));
    }
}
