package com.crypto.ch8;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** X-Wing (ML-KEM-768 + X25519) built from JDK parts, checked against the draft. */
class XWingVector {
    static final HexFormat HEX = HexFormat.of();
    static final byte[] LABEL = HEX.parseHex("5c2e2f2f5e5c");        // \.//^\

    /** Hands out the given values, one per call, instead of random bytes. */
    static class Fixed extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final byte[][] values;
        private int next;

        Fixed(byte[]... values) { this.values = values; }

        @Override
        public void nextBytes(byte[] bytes) {
            System.arraycopy(values[next++], 0, bytes, 0, bytes.length);
        }
    }

    static byte[] raw(PublicKey key, int len) {                  // strip X.509 header
        byte[] x509 = key.getEncoded();
        return Arrays.copyOfRange(x509, x509.length - len, x509.length);
    }

    static KeyPair pair(String alg, String set, byte[] seed) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(alg);
        gen.initialize(new NamedParameterSpec(set), new Fixed(seed));
        return gen.generateKeyPair();
    }

    static byte[] x25519(PrivateKey mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    static String sha256(byte[] data) throws Exception {
        return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    static void main() throws Exception {
        // draft-connolly-cfrg-xwing-kem-11, Appendix C, first vector
        byte[] seed = HEX.parseHex(
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        byte[] eseed = HEX.parseHex(
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"
            + "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2");
        String pkHash =                        // SHA-256 of the 1216-byte pk
            "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb";
        String ctHash =                        // SHA-256 of the 1120-byte ct
            "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33";
        byte[] ss = HEX.parseHex(
            "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384");

        // key generation: SHAKE256(seed) gives d || z for ML-KEM and the X25519 key
        byte[] expanded = new byte[96];
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(seed, 0, seed.length);
        shake.doFinal(expanded, 0, 96);
        KeyPair m = pair("ML-KEM", "ML-KEM-768", Arrays.copyOf(expanded, 64));
        KeyPair x = pair("X25519", "X25519", Arrays.copyOfRange(expanded, 64, 96));
        byte[] pkM = raw(m.getPublic(), 1184), pkX = raw(x.getPublic(), 32);
        ByteArrayOutputStream pk = new ByteArrayOutputStream();
        pk.writeBytes(pkM);
        pk.writeBytes(pkX);
        IO.println("public key " + pk.size() + " bytes, matches: "
            + sha256(pk.toByteArray()).equals(pkHash));

        // encapsulation: m = eseed[0..32) for ML-KEM, eseed[32..64) for X25519
        KEM.Encapsulated mlkem = KEM.getInstance("ML-KEM").newEncapsulator(
            m.getPublic(), new Fixed(Arrays.copyOf(eseed, 32))).encapsulate();
        KeyPair eph = pair("X25519", "X25519", Arrays.copyOfRange(eseed, 32, 64));
        byte[] ctX = raw(eph.getPublic(), 32);
        ByteArrayOutputStream ct = new ByteArrayOutputStream();
        ct.writeBytes(mlkem.encapsulation());
        ct.writeBytes(ctX);
        IO.println("ciphertext " + ct.size() + " bytes, matches: "
            + sha256(ct.toByteArray()).equals(ctHash));

        // combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || label)
        MessageDigest sha3 = MessageDigest.getInstance("SHA3-256");
        sha3.update(mlkem.key().getEncoded());
        sha3.update(x25519(eph.getPrivate(), x.getPublic()));
        sha3.update(ctX);
        sha3.update(pkX);
        sha3.update(LABEL);
        IO.println("shared secret matches: "
            + Arrays.equals(sha3.digest(), ss));

        // the recipient's side: decapsulate ML-KEM, X25519 with ct_X
        byte[] ssM = KEM.getInstance("ML-KEM").newDecapsulator(m.getPrivate())
            .decapsulate(mlkem.encapsulation()).getEncoded();
        byte[] le = ctX.clone();
        for (int i = 0; i < 16; i++) {
            byte t = le[i]; le[i] = le[31 - i]; le[31 - i] = t;
        }
        PublicKey ephPub = KeyFactory.getInstance("X25519").generatePublic(
            new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, le)));
        sha3.update(ssM);
        sha3.update(x25519(x.getPrivate(), ephPub));
        sha3.update(ctX);
        sha3.update(pkX);
        sha3.update(LABEL);
        IO.println("recipient agrees: " + Arrays.equals(sha3.digest(), ss));

        // Bouncy Castle's X-WING from the same seed decapsulates the same ciphertext
        KeyPairGenerator bcGen = KeyPairGenerator.getInstance("X-WING",
            new BouncyCastleProvider());
        bcGen.initialize(null, new Fixed(seed));
        PrivateKey bcKey = bcGen.generateKeyPair().getPrivate();
        byte[] bcSs = KEM.getInstance("X-WING", new BouncyCastleProvider())
            .newDecapsulator(bcKey).decapsulate(ct.toByteArray()).getEncoded();
        IO.println("BC X-WING agrees: " + Arrays.equals(bcSs, ss));
    }
}
