package com.crypto.ch7;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.params.LMOtsParameters;
import org.bouncycastle.crypto.params.LMSigParameters;
import org.bouncycastle.jcajce.spec.LMSHSSKeyGenParameterSpec;
import org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** HSS/LMS verification by hand (RFC 8554), compared with the JDK. */
class LmsByHand {
    static final int D_PBLC = 0x8080, D_MESG = 0x8181, D_LEAF = 0x8282,
        D_INTR = 0x8383;
    // LM-OTS types 1-4 (SHA-256, n = 32): Winternitz w, chains p, shift ls
    static final int[] W = {0, 1, 2, 4, 8}, P = {0, 265, 133, 67, 34},
        LS = {0, 7, 6, 4, 0};
    static final int[] H = {0, 0, 0, 0, 0, 5, 10, 15, 20, 25};   // LMS types 5-9

    static byte[] hash(byte[]... parts) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (byte[] part : parts) md.update(part);
        return md.digest();
    }

    static byte[] u32(int x) { return ByteBuffer.allocate(4).putInt(x).array(); }

    static byte[] u16(int x) { return new byte[] {(byte) (x >> 8), (byte) x}; }

    static int coef(byte[] s, int i, int w) {                // i-th w-bit digit
        return (s[i * w / 8] >> (8 - w * (i % (8 / w)) - w)) & ((1 << w) - 1);
    }

    /** One LMS signature over msg, checked against an LMS public key. */
    static boolean verifyLms(byte[] key, byte[] msg, byte[] sig) throws Exception {
        ByteBuffer k = ByteBuffer.wrap(key), s = ByteBuffer.wrap(sig);
        int lmsType = k.getInt(), otsType = k.getInt();
        byte[] id = new byte[16], root = new byte[32], c = new byte[32];
        k.get(id).get(root);
        int q = s.getInt();
        if (s.getInt() != otsType || q >= 1 << H[lmsType]) return false;
        s.get(c);
        int w = W[otsType], max = (1 << w) - 1;

        // LM-OTS: digest of the message, then w-bit digits and a checksum
        byte[] qc = Arrays.copyOf(hash(id, u32(q), u16(D_MESG), c, msg), 34);
        int sum = 0;
        for (int i = 0; i < 256 / w; i++) sum += max - coef(qc, i, w);
        sum <<= LS[otsType];
        qc[32] = (byte) (sum >> 8);
        qc[33] = (byte) sum;
        MessageDigest otsKey = MessageDigest.getInstance("SHA-256");
        otsKey.update(id);
        otsKey.update(u32(q));
        otsKey.update(u16(D_PBLC));
        for (int i = 0; i < P[otsType]; i++) {         // finish every chain
            byte[] y = new byte[32];
            s.get(y);
            for (int j = coef(qc, i, w); j < max; j++) {
                y = hash(id, u32(q), u16(i), new byte[] {(byte) j}, y);
            }
            otsKey.update(y);
        }

        // LMS: hash the one-time key into leaf q and climb to the root
        if (s.getInt() != lmsType) return false;
        int node = (1 << H[lmsType]) + q;
        byte[] t = hash(id, u32(node), u16(D_LEAF), otsKey.digest());
        while (node > 1) {
            byte[] sibling = new byte[32];
            s.get(sibling);
            t = (node & 1) == 1
                ? hash(id, u32(node / 2), u16(D_INTR), sibling, t)
                : hash(id, u32(node / 2), u16(D_INTR), t, sibling);
            node /= 2;
        }
        return !s.hasRemaining() && MessageDigest.isEqual(t, root);
    }

    static int lmsSigLength(byte[] sig, int off) {
        int p = P[ByteBuffer.wrap(sig).getInt(off + 4)];
        int lmsType = ByteBuffer.wrap(sig).getInt(off + 40 + p * 32);
        return 44 + p * 32 + H[lmsType] * 32;
    }

    /** HSS: each level signs the public key of the level below it. */
    static boolean verifyHss(byte[] pub, byte[] msg, byte[] sig) throws Exception {
        int levels = ByteBuffer.wrap(pub).getInt();
        if (ByteBuffer.wrap(sig).getInt() != levels - 1) return false;   // Nspk
        byte[] key = Arrays.copyOfRange(pub, 4, pub.length);
        int off = 4;
        for (int i = 0; i < levels; i++) {
            int len = lmsSigLength(sig, off);
            byte[] lmsSig = Arrays.copyOfRange(sig, off, off + len);
            off += len;
            byte[] signed = msg;
            if (i < levels - 1) {                        // a signed public key
                signed = Arrays.copyOfRange(sig, off, off + 56);
                off += 56;
            }
            if (!verifyLms(key, signed, lmsSig)) return false;
            key = signed;
        }
        return off == sig.length;
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        LMSKeyGenParameterSpec h5 = new LMSKeyGenParameterSpec(
            LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4);
        KeyPairGenerator lms = KeyPairGenerator.getInstance("LMS", "BC");
        for (int levels = 1; levels <= 2; levels++) {
            if (levels == 1) lms.initialize(h5);
            else lms.initialize(new LMSHSSKeyGenParameterSpec(h5, h5));
            KeyPair pair = lms.generateKeyPair();
            byte[] msg = "firmware 1.0".getBytes(StandardCharsets.UTF_8);
            Signature signer = Signature.getInstance("LMS", "BC");
            signer.initSign(pair.getPrivate());
            signer.update(msg);
            byte[] sig = signer.sign();

            byte[] pub = SubjectPublicKeyInfo.getInstance(pair.getPublic()
                .getEncoded()).getPublicKeyData().getOctets();
            PublicKey jdkKey = KeyFactory.getInstance("HSS/LMS")
                .generatePublic(new X509EncodedKeySpec(pair.getPublic()
                    .getEncoded()));
            Signature jdk = Signature.getInstance("HSS/LMS");
            jdk.initVerify(jdkKey);
            jdk.update(msg);
            byte[] other = "firmware 6.6".getBytes(StandardCharsets.UTF_8);
            IO.println(("%d level(s): signature %d bytes, by hand %b, JDK %b,"
                + " other message %b").formatted(levels, sig.length,
                verifyHss(pub, msg, sig), jdk.verify(sig),
                verifyHss(pub, other, sig)));
        }
    }
}
