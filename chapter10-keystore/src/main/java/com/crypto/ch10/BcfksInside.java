package com.crypto.ch10;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.KeyStore;
import java.security.Security;
import java.util.Collections;
import java.util.Map;
import javax.crypto.KeyGenerator;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.bc.EncryptedObjectStoreData;
import org.bouncycastle.asn1.bc.ObjectStore;
import org.bouncycastle.asn1.bc.PbkdMacIntegrityCheck;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Stores two secret keys in a BCFKS key store, and prints how it is protected. */
class BcfksInside {
    static final char[] PW = "changeit".toCharArray();
    static final Map<String, String> NAMES = Map.of(
        "1.2.840.113549.1.5.12", "PBKDF2",
        "1.2.840.113549.1.5.13", "PBES2",
        "1.2.840.113549.2.11", "HMAC-SHA512",
        "2.16.840.1.101.3.4.1.47", "AES-256-CCM");

    static String name(ASN1ObjectIdentifier oid) {
        return NAMES.getOrDefault(oid.getId(), oid.getId());
    }

    static String pbkdf2(KeyDerivationFunc kdf) {
        PBKDF2Params p = PBKDF2Params.getInstance(kdf.getParameters());
        return name(kdf.getAlgorithm()) + "-" + name(p.getPrf().getAlgorithm()) + ", "
            + p.getIterationCount() + " iterations, " + p.getKeyLength()
            + "-byte key";
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyStore ks = KeyStore.getInstance("BCFKS", "BC");
        ks.load(null, null);
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        KeyStore.PasswordProtection pw = new KeyStore.PasswordProtection(PW);
        ks.setEntry("data-key", new KeyStore.SecretKeyEntry(kg.generateKey()), pw);
        ks.setEntry("archive-key", new KeyStore.SecretKeyEntry(kg.generateKey()), pw);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ks.store(out, PW);
        IO.println("BCFKS, " + out.size() + " bytes");

        ObjectStore store = ObjectStore.getInstance(out.toByteArray());
        EncryptedObjectStoreData data = EncryptedObjectStoreData.getInstance(
            store.getStoreData());
        PBES2Parameters enc = PBES2Parameters.getInstance(
            data.getEncryptionAlgorithm().getParameters());
        IO.println("store data: " + name(
            data.getEncryptionAlgorithm().getAlgorithm()) + ", "
            + data.getEncryptedContent().getOctets().length + " encrypted bytes");
        IO.println("  key     : " + pbkdf2(enc.getKeyDerivationFunc()));
        IO.println("  cipher  : " + name(
            enc.getEncryptionScheme().getAlgorithm()));
        PbkdMacIntegrityCheck mac = PbkdMacIntegrityCheck.getInstance(
            store.getIntegrityCheck().getIntegrityCheck());
        IO.println("integrity : " + name(
            mac.getMacAlgorithm().getAlgorithm()) + ", " + mac.getMac().length
            + "-byte MAC");
        IO.println("  key     : " + pbkdf2(mac.getPbkdAlgorithm()));

        KeyStore copy = KeyStore.getInstance("BCFKS", "BC");
        copy.load(new ByteArrayInputStream(out.toByteArray()), PW);
        IO.println("read back : " + Collections.list(copy.aliases()));
    }
}
