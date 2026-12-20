package com.crypto.ch10;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HexFormat;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.PBEParameterSpec;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Stores the three kinds of entry in a PKCS12 key store, and reads them back. */
class KeyStoreBasics {
    static final char[] PW = "changeit".toCharArray();

    static X509Certificate selfSigned(KeyPair keys, String name) throws Exception {
        Instant now = Instant.now();
        return new JcaX509CertificateConverter().getCertificate(
            new JcaX509v3CertificateBuilder(new X500Name(name),
                new BigInteger(64, new SecureRandom()), Date.from(now),
                Date.from(now.plus(Duration.ofDays(365))), new X500Name(name),
                keys.getPublic())
            .build(new JcaContentSignerBuilder("SHA256withECDSA")
                .build(keys.getPrivate())));
    }

    static String type(KeyStore ks, String alias) throws Exception {
        if (ks.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) {
            int n = ks.getCertificateChain(alias).length;
            return "PrivateKeyEntry, chain of " + n;
        }
        if (ks.entryInstanceOf(alias, KeyStore.SecretKeyEntry.class)) {
            return "SecretKeyEntry";
        }
        return "TrustedCertificateEntry";
    }

    static void main() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        KeyPair server = kpg.generateKeyPair();
        X509Certificate cert = selfSigned(server, "CN=server");
        X509Certificate root = selfSigned(kpg.generateKeyPair(), "CN=Notes Root CA");
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey aes = kg.generateKey();

        // an empty store; load(null, null) creates it
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        KeyStore.PasswordProtection pw = new KeyStore.PasswordProtection(PW);
        ks.setEntry("server", new KeyStore.PrivateKeyEntry(server.getPrivate(),
            new Certificate[] {cert}), pw);
        ks.setEntry("aes", new KeyStore.SecretKeyEntry(aes), pw);
        ks.setCertificateEntry("root", root);
        // one entry with its own algorithm and iteration count
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        KeyStore.PasswordProtection strong = new KeyStore.PasswordProtection(PW,
            "PBEWithHmacSHA512AndAES_256", new PBEParameterSpec(salt, 600_000));
        ks.setEntry("archive", new KeyStore.SecretKeyEntry(kg.generateKey()), strong);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ks.store(out, PW);
        byte[] file = out.toByteArray();
        IO.println("stored " + ks.size() + " entries in " + file.length
            + " bytes");

        KeyStore copy = KeyStore.getInstance("PKCS12");
        copy.load(new ByteArrayInputStream(file), PW);
        for (String alias : Collections.list(copy.aliases()).stream().sorted()
                .toList()) {
            IO.println("  %-8s %s".formatted(alias, type(copy, alias)));
        }
        KeyStore.PrivateKeyEntry e = (KeyStore.PrivateKeyEntry) copy.getEntry(
            "server", pw);
        IO.println("same private key: " + Arrays.equals(
            e.getPrivateKey().getEncoded(), server.getPrivate().getEncoded()));
        IO.println("same certificate: " + e.getCertificate().equals(cert));
        SecretKey back = ((KeyStore.SecretKeyEntry) copy.getEntry("aes", pw))
            .getSecretKey();
        IO.println("same AES key    : " + Arrays.equals(back.getEncoded(),
            aes.getEncoded()));
        for (KeyStore.Entry.Attribute a : e.getAttributes()) {
            String value = a.getValue();
            if (a.getName().equals("1.2.840.113549.1.9.21")) {   // localKeyID
                value = new String(HexFormat.ofDelimiter(":").parseHex(value),
                    StandardCharsets.US_ASCII);
            }
            IO.println("  attribute " + a.getName() + " = " + value);
        }

        try {
            KeyStore.getInstance("PKCS12").load(new ByteArrayInputStream(file),
                "wrong".toCharArray());
        } catch (IOException ex) {
            IO.println("wrong password: " + ex.getMessage());
        }
    }
}
