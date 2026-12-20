package com.crypto.ch9;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

/** The messages of an ACME client, built offline and checked against RFC vectors. */
class AcmeMessages {
    static final Base64.Encoder B64U = Base64.getUrlEncoder().withoutPadding();
    static final Base64.Decoder B64D = Base64.getUrlDecoder();

    static String b64u(byte[] b) {
        return B64U.encodeToString(b);
    }

    static String b64u(String s) {
        return b64u(s.getBytes(StandardCharsets.UTF_8));
    }

    static byte[] sha256(String s) throws Exception {
        return MessageDigest.getInstance("SHA-256")
            .digest(s.getBytes(StandardCharsets.UTF_8));
    }

    /** An unsigned big-endian integer in exactly len bytes (len 0: shortest). */
    static byte[] unsigned(BigInteger v, int len) {
        byte[] b = v.toByteArray();
        if (b.length > 1 && b[0] == 0) {
            b = Arrays.copyOfRange(b, 1, b.length);
        }
        if (len == 0 || b.length == len) {
            return b;
        }
        byte[] out = new byte[len];
        System.arraycopy(b, 0, out, len - b.length, b.length);
        return out;
    }

    /** The JWK of a public key with only the required members, in RFC 7638 order. */
    static String jwk(PublicKey key) {
        if (key instanceof ECPublicKey ec) {
            ECPoint w = ec.getW();
            return "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\""
                + b64u(unsigned(w.getAffineX(), 32)) + "\",\"y\":\""
                + b64u(unsigned(w.getAffineY(), 32)) + "\"}";
        }
        RSAPublicKey rsa = (RSAPublicKey) key;
        return "{\"e\":\"" + b64u(unsigned(rsa.getPublicExponent(), 0))
            + "\",\"kty\":\"RSA\",\"n\":\"" + b64u(unsigned(rsa.getModulus(), 0))
            + "\"}";
    }

    /** RFC 7638: base64url(SHA-256(JWK with the required members, sorted)). */
    static String thumbprint(PublicKey key) throws Exception {
        return b64u(sha256(jwk(key)));
    }

    /** A JWS in the flattened JSON serialization of ACME, signed with ES256. */
    static String jws(String header, String payload, PrivateKey key)
            throws Exception {
        String input = b64u(header) + "." + b64u(payload);
        Signature es256 = Signature.getInstance("SHA256withECDSAinP1363Format");
        es256.initSign(key);
        es256.update(input.getBytes(StandardCharsets.US_ASCII));
        return "{\"protected\":\"" + b64u(header) + "\",\"payload\":\""
            + b64u(payload) + "\",\"signature\":\"" + b64u(es256.sign()) + "\"}";
    }

    static PublicKey p256(String x, String y) throws Exception {
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec("secp256r1"));
        ECPoint w = new ECPoint(new BigInteger(1, B64D.decode(x)),
            new BigInteger(1, B64D.decode(y)));
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w,
            params.getParameterSpec(ECParameterSpec.class)));
    }

    static void main() throws Exception {
        // 1. RFC 7638, section 3.1: the thumbprint of the example RSA key
        String n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAt"
            + "VT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6"
            + "4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FD"
            + "W2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9"
            + "1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINH"
            + "aQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        PublicKey rfcRsa = KeyFactory.getInstance("RSA").generatePublic(
            new RSAPublicKeySpec(new BigInteger(1, B64D.decode(n)),
                BigInteger.valueOf(65537)));
        IO.println("RFC 7638 thumbprint : " + thumbprint(rfcRsa)
            .equals("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"));

        // 2. RFC 7515, appendix A.3: an ES256 signature is r || s, 64 bytes
        PublicKey rfcEc = p256("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0");
        String input = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMD"
            + "A4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        byte[] sig = B64D.decode("DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfT"
            + "jDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q");
        Signature check = Signature.getInstance("SHA256withECDSAinP1363Format");
        check.initVerify(rfcEc);
        check.update(input.getBytes(StandardCharsets.US_ASCII));
        IO.println("RFC 7515 ES256 JWS  : " + check.verify(sig)
            + " (" + sig.length + "-byte signature)");

        // 3. our account key and the newAccount request, signed with it
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair account = gen.generateKeyPair();
        String header = "{\"alg\":\"ES256\",\"jwk\":" + jwk(account.getPublic())
            + ",\"nonce\":\"oFvnlFP1wIhRlYS2jTaXbA\","
            + "\"url\":\"https://acme.example.com/acme/new-account\"}";
        String newAccount = jws(header, "{\"termsOfServiceAgreed\":true}",
            account.getPrivate());
        IO.println("newAccount JWS      : "
            + newAccount.length() + " characters");
        String thumb = thumbprint(account.getPublic());
        IO.println("thumbprint          : " + thumb.length()
            + " characters, " + thumb.substring(0, 10) + "...");

        // 4. the answers to the three challenges, for the token of RFC 8555
        String token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
        String keyAuth = token + "." + thumb;
        IO.println("key authorization   : " + keyAuth.length()
            + " characters = token . thumbprint");
        IO.println("http-01 URL         : http://www.example.org"
            + "/.well-known/acme-challenge/" + token.substring(0, 4) + "...");
        IO.println("http-01 body        : the key authorization");
        IO.println("dns-01 TXT record   : _acme-challenge.www.example.org = "
            + b64u(sha256(keyAuth)).substring(0, 8) + "...");
        IO.println("tls-alpn-01         : acmeIdentifier, "
            + sha256(keyAuth).length + "-byte SHA-256 of the key authorization");

        // 5. finalize: a CSR for a new server key, with the names in an extension
        KeyPair server = gen.generateKeyPair();
        Extensions names = new Extensions(new Extension(
            Extension.subjectAlternativeName, false, new GeneralNames(
                new GeneralName[] {
                    new GeneralName(GeneralName.dNSName, "www.example.org"),
                    new GeneralName(GeneralName.dNSName, "example.org")})
                .getEncoded()));
        PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(
                new X500Name(new RDN[0]),
                server.getPublic())
            .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, names)
            .build(new JcaContentSignerBuilder("SHA256withECDSA")
                .build(server.getPrivate()));
        boolean csrOk = csr.isSignatureValid(new JcaContentVerifierProviderBuilder()
            .build(server.getPublic()));
        IO.println("CSR                 : " + csr.getEncoded().length
            + " bytes, signature valid " + csrOk);
        String finalizeBody = "{\"csr\":\"" + b64u(csr.getEncoded()) + "\"}";
        IO.println("finalize payload    : " + finalizeBody.length()
            + " characters");
        IO.println("same as account key : "
            + server.getPublic().equals(account.getPublic()));
    }
}
