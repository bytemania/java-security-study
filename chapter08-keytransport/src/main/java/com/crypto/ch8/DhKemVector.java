package com.crypto.ch8;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.KDF;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;

/** DHKEM(X25519, HKDF-SHA256) in the JDK KEM class, checked against RFC 9180. */
class DhKemVector {
    static final HexFormat HEX = HexFormat.of();

    /** Hands out a fixed value instead of random bytes. */
    static class Fixed extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final byte[] value;

        Fixed(byte[] value) { this.value = value; }

        @Override
        public void nextBytes(byte[] bytes) {
            System.arraycopy(value, 0, bytes, 0, bytes.length);
        }
    }

    static PublicKey x25519Public(byte[] u) throws Exception {
        byte[] le = u.clone();                         // little-endian on the wire
        for (int i = 0; i < 16; i++) {
            byte t = le[i]; le[i] = le[31 - i]; le[31 - i] = t;
        }
        return KeyFactory.getInstance("X25519").generatePublic(
            new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, le)));
    }

    static PrivateKey x25519Private(byte[] scalar) throws Exception {
        return KeyFactory.getInstance("X25519").generatePrivate(
            new XECPrivateKeySpec(NamedParameterSpec.X25519, scalar));
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) out.writeBytes(p);
        return out.toByteArray();
    }

    /** RFC 9180, 4.1: ExtractAndExpand(dh, enc || pkR) with labelled HKDF. */
    static byte[] byHand(byte[] dh, byte[] kemContext) throws Exception {
        byte[] v1 = "HPKE-v1".getBytes(StandardCharsets.US_ASCII);
        byte[] suite = {'K', 'E', 'M', 0x00, 0x20};    // kem_id 0x0020
        byte[] ikm = concat(v1, suite, "eae_prk".getBytes(StandardCharsets.US_ASCII),
            dh);
        byte[] info = concat(new byte[] {0, 32}, v1, suite,
            "shared_secret".getBytes(StandardCharsets.US_ASCII), kemContext);
        KDF hkdf = KDF.getInstance("HKDF-SHA256");
        return hkdf.deriveData(HKDFParameterSpec.ofExtract().addIKM(ikm)
            .thenExpand(info, 32));
    }

    static void main() throws Exception {
        // RFC 9180, Appendix A.1.1 (mode base)
        byte[] skEm = HEX.parseHex(
            "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736");
        byte[] pkRm = HEX.parseHex(
            "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
        byte[] skRm = HEX.parseHex(
            "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
        byte[] enc = HEX.parseHex(
            "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
        byte[] expected = HEX.parseHex(
            "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc");

        // sender: the ephemeral key comes from the "random" bytes skEm
        KEM kem = KEM.getInstance("DHKEM");
        KEM.Encapsulated sent = kem.newEncapsulator(x25519Public(pkRm),
            new Fixed(skEm)).encapsulate();
        IO.println("enc matches       : "
            + Arrays.equals(sent.encapsulation(), enc));
        IO.println("sender secret     : "
            + Arrays.equals(sent.key().getEncoded(), expected));

        // recipient: only the private key and enc are needed
        SecretKey got = kem.newDecapsulator(x25519Private(skRm)).decapsulate(enc);
        IO.println("recipient secret  : "
            + Arrays.equals(got.getEncoded(), expected));

        // by hand: X25519, then HKDF over the DH output and both public keys
        KeyAgreement x = KeyAgreement.getInstance("X25519");
        x.init(x25519Private(skRm));
        x.doPhase(x25519Public(enc), true);
        byte[] dh = x.generateSecret();
        IO.println("raw DH = secret   : " + Arrays.equals(dh, expected));
        IO.println("by hand = secret  : "
            + Arrays.equals(byHand(dh, concat(enc, pkRm)), expected));
    }
}
