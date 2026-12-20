package com.crypto.ch10;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import javax.crypto.KeyGenerator;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** The same key and certificate stored in each KeyStore type of the JDK and BC. */
class StoreFormats {
    static final char[] PW = "changeit".toCharArray();

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        Instant now = Instant.now();
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(
            new JcaX509v3CertificateBuilder(new X500Name("CN=server"),
                BigInteger.ONE, Date.from(now),
                Date.from(now.plus(Duration.ofDays(365))),
                new X500Name("CN=server"), keys.getPublic())
            .build(new JcaContentSignerBuilder("SHA256withECDSA")
                .build(keys.getPrivate())));
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        KeyStore.PasswordProtection pw = new KeyStore.PasswordProtection(PW);

        String[][] types = {{"PKCS12", "SUN"}, {"JKS", "SUN"}, {"JCEKS", "SunJCE"},
            {"PKCS12", "BC"}, {"PKCS12-AES256-AES128", "BC"}, {"PKCS12-PBMAC1", "BC"},
            {"BKS", "BC"}, {"BCFKS", "BC"}};
        IO.println("%-21s %-8s %5s  %-6s %s".formatted("type", "provider", "bytes",
            "secret", "JDK PKCS12 reads it"));
        for (String[] t : types) {
            KeyStore ks = KeyStore.getInstance(t[0], t[1]);
            ks.load(null, null);
            ks.setEntry("server", new KeyStore.PrivateKeyEntry(keys.getPrivate(),
                new Certificate[] {cert}), pw);
            String secret = "yes";
            try {
                ks.setEntry("aes", new KeyStore.SecretKeyEntry(kg.generateKey()), pw);
            } catch (KeyStoreException e) {
                secret = "no";
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ks.store(out, PW);
            String jdk;
            try {
                KeyStore p12 = KeyStore.getInstance("PKCS12", "SUN");
                p12.load(new ByteArrayInputStream(out.toByteArray()), PW);
                int n = p12.size();
                jdk = "yes, " + n + (n == 1 ? " entry" : " entries");
            } catch (Exception e) {
                jdk = "no";
            }
            IO.println("%-21s %-8s %5d  %-6s %s".formatted(t[0], t[1], out.size(),
                secret, jdk));
        }
    }
}
