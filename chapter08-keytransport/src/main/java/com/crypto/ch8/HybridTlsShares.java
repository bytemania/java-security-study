package com.crypto.ch8;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;

/** The X25519MLKEM768 key shares of TLS 1.3 (RFC 10024), built with the JDK. */
class HybridTlsShares {
    /** X.509 header of an ML-KEM-768 public key; the raw key follows it. */
    static final byte[] MLKEM768_X509 =
        HexFormat.of().parseHex("308204b2300b0609608648016503040402038204a100");

    static KeyPair generate(String alg, String set) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(alg);
        gen.initialize(new NamedParameterSpec(set));
        return gen.generateKeyPair();
    }

    static byte[] tail(byte[] data, int len) {
        return Arrays.copyOfRange(data, data.length - len, data.length);
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    static PublicKey x25519(byte[] u) throws Exception {
        byte[] le = u.clone();
        for (int i = 0; i < 16; i++) {
            byte t = le[i]; le[i] = le[31 - i]; le[31 - i] = t;
        }
        return KeyFactory.getInstance("X25519").generatePublic(
            new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, le)));
    }

    static byte[] dh(PrivateKey mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    static void main() throws Exception {
        // ClientHello: key_exchange = ML-KEM-768 encapsulation key || X25519 share
        KeyPair cM = generate("ML-KEM", "ML-KEM-768");
        KeyPair cX = generate("X25519", "X25519");
        byte[] clientShare = concat(tail(cM.getPublic().getEncoded(), 1184),
            tail(cX.getPublic().getEncoded(), 32));

        // ServerHello: split the share, encapsulate, add an X25519 share
        PublicKey ek = KeyFactory.getInstance("ML-KEM").generatePublic(
            new X509EncodedKeySpec(concat(MLKEM768_X509,
                Arrays.copyOf(clientShare, 1184))));
        KEM.Encapsulated enc = KEM.getInstance("ML-KEM").newEncapsulator(ek)
            .encapsulate();
        KeyPair sX = generate("X25519", "X25519");
        byte[] serverShare = concat(enc.encapsulation(),
            tail(sX.getPublic().getEncoded(), 32));
        byte[] serverSecret = concat(enc.key().getEncoded(),
            dh(sX.getPrivate(), x25519(tail(clientShare, 32))));

        // client: decapsulate the first 1088 bytes, X25519 with the last 32
        byte[] ssM = KEM.getInstance("ML-KEM").newDecapsulator(cM.getPrivate())
            .decapsulate(Arrays.copyOf(serverShare, 1088)).getEncoded();
        byte[] clientSecret = concat(ssM,
            dh(cX.getPrivate(), x25519(tail(serverShare, 32))));

        IO.println("client key_exchange : " + clientShare.length + " bytes");
        IO.println("server key_exchange : " + serverShare.length + " bytes");
        IO.println("shared secret       : " + clientSecret.length
            + " bytes = ML-KEM (32) || X25519 (32)");
        IO.println("both sides agree    : "
            + Arrays.equals(clientSecret, serverSecret));
        IO.println("X25519 alone sends  : 32 + 32 bytes");
    }
}
