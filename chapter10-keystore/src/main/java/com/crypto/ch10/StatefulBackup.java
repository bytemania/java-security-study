package com.crypto.ch10;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.crypto.params.LMOtsParameters;
import org.bouncycastle.crypto.params.LMSigParameters;
import org.bouncycastle.jcajce.interfaces.LMSPrivateKey;
import org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Restoring a key store backup makes an LMS key reuse its one-time keys. */
class StatefulBackup {
    static final char[] PW = "changeit".toCharArray();

    /** The leaf q of an HSS signature with one level: after Nspk (4 bytes). */
    static int leaf(byte[] hssSignature) {
        return ByteBuffer.wrap(hssSignature, 4, 4).getInt();
    }

    static byte[] sign(PrivateKey key, String message) throws Exception {
        Signature s = Signature.getInstance("LMS", "BC");
        s.initSign(key);
        s.update(message.getBytes(StandardCharsets.UTF_8));
        return s.sign();
    }

    static boolean verify(Certificate cert, String message, byte[] sig)
            throws Exception {
        Signature v = Signature.getInstance("LMS", "BC");
        v.initVerify(cert.getPublicKey());
        v.update(message.getBytes(StandardCharsets.UTF_8));
        return v.verify(sig);
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("LMS", "BC");
        kpg.initialize(new LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5,
            LMOtsParameters.sha256_n32_w4));               // 2^5 = 32 signatures
        KeyPair keys = kpg.generateKeyPair();
        X500Name name = new X500Name("CN=LMS example");
        Certificate cert = new JcaX509CertificateConverter().getCertificate(
            new JcaX509v3CertificateBuilder(name, BigInteger.ONE, new Date(),
                new Date(System.currentTimeMillis() + 86_400_000L), name,
                keys.getPublic())
            .build(new JcaContentSignerBuilder("LMS").setProvider("BC")
                .build(keys.getPrivate())));                // uses leaf 0

        // the key store, as a backup would copy it
        KeyStore ks = KeyStore.getInstance("BCFKS", "BC");
        ks.load(null, null);
        ks.setKeyEntry("lms", keys.getPrivate(), PW, new Certificate[] {cert});
        ByteArrayOutputStream backup = new ByteArrayOutputStream();
        ks.store(backup, PW);
        LMSPrivateKey key = (LMSPrivateKey) keys.getPrivate();
        IO.println("index in the backup : " + key.getIndex());

        byte[] first = sign(key, "pay 10 to Alice");
        IO.println("first signature     : leaf " + leaf(first)
            + ", next index " + key.getIndex() + ", left "
            + key.getUsagesRemaining());

        // the machine fails; the key store is restored from the backup
        KeyStore restored = KeyStore.getInstance("BCFKS", "BC");
        restored.load(new ByteArrayInputStream(backup.toByteArray()), PW);
        LMSPrivateKey old = (LMSPrivateKey) restored.getKey("lms", PW);
        IO.println("restored index      : " + old.getIndex());
        byte[] second = sign(old, "pay 10 to Mallory");
        IO.println("second signature    : leaf " + leaf(second));
        IO.println("one-time key reused : " + (leaf(first) == leaf(second)));

        IO.println("both verify         : "
            + (verify(cert, "pay 10 to Alice", first)
                && verify(cert, "pay 10 to Mallory", second)));
    }
}
