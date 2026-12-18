package com.crypto.ch8;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.KDF;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Bilateral key confirmation (SP 800-56A, 5.9) after an X25519 exchange. */
class KeyConfirmation {
    static final byte[] ID_U = "alice@example.com".getBytes(StandardCharsets.UTF_8);
    static final byte[] ID_V = "bob@example.com".getBytes(StandardCharsets.UTF_8);

    /** Derives MacKey || session key (64 bytes) from the shared secret. */
    static byte[] keying(PrivateKey mine, PublicKey theirs, byte[] salt)
            throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(mine);
        ka.doPhase(theirs, true);
        KDF hkdf = KDF.getInstance("HKDF-SHA256");
        return hkdf.deriveData(HKDFParameterSpec.ofExtract()
            .addIKM(ka.generateSecret()).addSalt(salt)
            .thenExpand("KC example".getBytes(StandardCharsets.UTF_8), 64));
    }

    /** MacTag = HMAC(MacKey, label || ID_P || ID_R || Ephem_P || Ephem_R). */
    static byte[] tag(byte[] keying, String label, byte[] idP, byte[] idR,
            byte[] ephP, byte[] ephR) throws Exception {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        data.writeBytes(label.getBytes(StandardCharsets.US_ASCII));
        data.writeBytes(idP);
        data.writeBytes(idR);
        data.writeBytes(ephP);
        data.writeBytes(ephR);
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(keying, 0, 32, "HmacSHA256"));   // MacKey only
        return hmac.doFinal(data.toByteArray());
    }

    static void main() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("X25519");
        KeyPair u = gen.generateKeyPair(), v = gen.generateKeyPair();
        byte[] ephU = u.getPublic().getEncoded(), ephV = v.getPublic().getEncoded();
        byte[] salt = new byte[32];

        byte[] atU = keying(u.getPrivate(), v.getPublic(), salt);
        byte[] atV = keying(v.getPrivate(), u.getPublic(), salt);
        // V proves it has the key, then U does; the labels differ by direction
        byte[] tagV = tag(atV, "KC_2_V", ID_V, ID_U, ephV, ephU);
        byte[] tagU = tag(atU, "KC_2_U", ID_U, ID_V, ephU, ephV);
        IO.println("U accepts V's tag : " + MessageDigest.isEqual(tagV,
            tag(atU, "KC_2_V", ID_V, ID_U, ephV, ephU)));
        IO.println("V accepts U's tag : " + MessageDigest.isEqual(tagU,
            tag(atV, "KC_2_U", ID_U, ID_V, ephU, ephV)));
        IO.println("tags differ       : "
            + !MessageDigest.isEqual(tagU, tagV));

        // a share replaced in transit: V computes another key, and U sees it
        KeyPair m = gen.generateKeyPair();
        byte[] atV2 = keying(v.getPrivate(), m.getPublic(), salt);
        byte[] ephM = m.getPublic().getEncoded();
        byte[] tagV2 = tag(atV2, "KC_2_V", ID_V, ID_U, ephV, ephM);
        byte[] expected = tag(atU, "KC_2_V", ID_V, ID_U, ephV, ephU);
        IO.println("share replaced    : U accepts "
            + MessageDigest.isEqual(tagV2, expected));
    }
}
