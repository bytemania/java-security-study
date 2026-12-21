package com.crypto.ch12;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import javax.security.auth.x500.X500Principal;

/** Reads a PKCS#10 request with a small DER reader and checks it with the JDK. */
class CsrByHand {

    /** One DER element: tag, start offset, header length and content length. */
    record Tlv(int tag, int start, int hdr, int len) {
        int content() { return start + hdr; }
        int end() { return start + hdr + len; }
    }

    static final Map<String, String> NAMES = Map.of(
        "1.2.840.113549.1.9.14", "extensionRequest",
        "1.2.840.113549.1.9.7", "challengePassword",
        "2.5.29.17", "subjectAltName",
        "2.5.29.14", "subjectKeyIdentifier",
        "2.5.29.15", "keyUsage");

    static Tlv read(byte[] b, int off) {
        int tag = b[off] & 0xff, len = b[off + 1] & 0xff, hdr = 2;
        if (len > 0x7f) {                         // long form: next n bytes
            int n = len & 0x7f;
            len = new BigInteger(1, Arrays.copyOfRange(b, off + 2, off + 2 + n))
                .intValueExact();
            hdr += n;
        }
        return new Tlv(tag, off, hdr, len);
    }

    static Tlv[] children(byte[] b, Tlv t) {
        Tlv[] out = new Tlv[0];
        for (int p = t.content(); p < t.end(); p = out[out.length - 1].end()) {
            out = Arrays.copyOf(out, out.length + 1);
            out[out.length - 1] = read(b, p);
        }
        return out;
    }

    static String oid(byte[] b, Tlv t) {          // X.690 8.19: base-128 arcs
        StringBuilder s = new StringBuilder();
        long v = 0;
        for (int i = t.content(); i < t.end(); i++) {
            v = (v << 7) | (b[i] & 0x7f);
            if ((b[i] & 0x80) == 0) {
                if (s.isEmpty()) {
                    s.append(v < 80 ? v / 40 : 2).append('.')
                     .append(v < 80 ? v % 40 : v - 80);
                } else {
                    s.append('.').append(v);
                }
                v = 0;
            }
        }
        return s.toString();
    }

    static byte[] bytes(byte[] b, Tlv t) {
        return Arrays.copyOfRange(b, t.start(), t.end());
    }

    static void main(String[] args) throws Exception {
        String pem = Files.readString(Path.of(args[0]));
        byte[] der = Base64.getMimeDecoder().decode(
            pem.replaceAll("-----[A-Z ]+-----", ""));
        IO.println("CSR                 " + args[0] + ", "
            + der.length + " bytes of DER");

        Tlv[] csr = children(der, read(der, 0));  // info, algorithm, signature
        Tlv[] info = children(der, csr[0]);       // version, subject, key, attrs
        IO.println("version             " + der[info[0].content()]
            + " (v1)");
        IO.println("subject             "
            + new X500Principal(bytes(der, info[1])));

        byte[] spki = bytes(der, info[2]);
        String keyOid = oid(der, children(der, children(der, info[2])[0])[0]);
        PublicKey key = KeyFactory.getInstance(keyOid)
            .generatePublic(new X509EncodedKeySpec(spki));
        IO.println("key                 " + keyOid + " = "
            + key.getAlgorithm() + ", " + spki.length + "-byte SPKI");

        for (Tlv attr : children(der, info[3])) { // [0] IMPLICIT SET OF Attribute
            Tlv[] typeAndValues = children(der, attr);
            String type = oid(der, typeAndValues[0]);
            IO.println("attribute           " + type + " "
                + NAMES.getOrDefault(type, ""));
            if (type.equals("1.2.840.113549.1.9.14")) {
                Tlv exts = children(der, typeAndValues[1])[0];
                for (Tlv ext : children(der, exts)) {
                    String id = oid(der, children(der, ext)[0]);
                    IO.println("  extension         " + id + " "
                        + NAMES.getOrDefault(id, ""));
                }
            }
        }

        String sigOid = oid(der, children(der, csr[1])[0]);
        byte[] signed = bytes(der, csr[0]);       // the whole info TLV is signed
        byte[] sig = Arrays.copyOfRange(der, csr[2].content() + 1, csr[2].end());
        IO.println("signature           " + sigOid + ", "
            + sig.length + " bytes over " + signed.length + " bytes");

        Signature verifier = Signature.getInstance(sigOid);
        verifier.initVerify(key);
        verifier.update(signed);
        IO.println("signature valid     " + verifier.verify(sig));

        int inName = info[1].end() - 2 - csr[0].start();   // a byte of the name
        signed[inName] ^= 1;
        verifier.initVerify(key);
        verifier.update(signed);
        IO.println("subject altered     " + verifier.verify(sig));
    }
}
