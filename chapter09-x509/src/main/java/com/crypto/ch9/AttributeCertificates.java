package com.crypto.ch9;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Attribute;
import org.bouncycastle.asn1.x509.RoleSyntax;
import org.bouncycastle.asn1.x509.X509AttributeIdentifiers;
import org.bouncycastle.cert.AttributeCertificateHolder;
import org.bouncycastle.cert.AttributeCertificateIssuer;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2AttributeCertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

/** An attribute certificate: a role for the holder of a public key certificate. */
class AttributeCertificates {
    static X509CertificateHolder selfSigned(String dn, KeyPair pair)
            throws Exception {
        X500Name name = new X500Name(dn);
        Instant now = Instant.now();
        return new JcaX509v3CertificateBuilder(name,
                new BigInteger(159, new SecureRandom()), Date.from(now),
                Date.from(now.plus(Duration.ofDays(365))), name, pair.getPublic())
            .build(new JcaContentSignerBuilder("Ed25519").build(pair.getPrivate()));
    }

    static void main() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("Ed25519");
        KeyPair aliceKeys = gen.generateKeyPair();
        KeyPair authorityKeys = gen.generateKeyPair();
        X509CertificateHolder alice =
            selfSigned("O=Crypto Notes,CN=Alice Silva", aliceKeys);
        X509CertificateHolder bob =
            selfSigned("O=Crypto Notes,CN=Bob Santos", gen.generateKeyPair());

        // the holder is named by the issuer and serial number of Alice's certificate
        Instant now = Instant.now();
        AttributeCertificateHolder holder = new AttributeCertificateHolder(alice);
        AttributeCertificateIssuer issuer = new AttributeCertificateIssuer(
            new X500Name("O=Crypto Notes,CN=Release Authority"));
        X509v2AttributeCertificateBuilder builder =
            new X509v2AttributeCertificateBuilder(holder, issuer,
            new BigInteger(159, new SecureRandom()),
            Date.from(now), Date.from(now.plus(Duration.ofHours(8))));
        builder.addAttribute(X509AttributeIdentifiers.id_at_role,
            new RoleSyntax("deployer"));
        X509AttributeCertificateHolder ac = builder.build(
            new JcaContentSignerBuilder("Ed25519").build(authorityKeys.getPrivate()));

        IO.println("size            : " + ac.getEncoded().length + " bytes");
        IO.println("version         : " + ac.getVersion());
        IO.println("issuer          : " + ac.getIssuer().getNames()[0]);
        IO.println("valid for       : " + Duration.between(
            ac.getNotBefore().toInstant(), ac.getNotAfter().toInstant()).toHours()
            + " hours");
        Attribute[] roles = ac.getAttributes(X509AttributeIdentifiers.id_at_role);
        for (Attribute attr : roles) {
            RoleSyntax role =
                RoleSyntax.getInstance(attr.getAttrValues().getObjectAt(0));
            IO.println("role            : " + role.getRoleNameAsString()
                + " (" + attr.getAttrType() + ")");
        }
        boolean valid = ac.isSignatureValid(
            new JcaContentVerifierProviderBuilder().build(authorityKeys.getPublic()));
        IO.println("signature valid : " + valid);
        IO.println("valid now       : " + ac.isValidOn(new Date()));

        // the role belongs to whoever proves possession of Alice's key, not to Bob
        IO.println("holder is Alice : " + ac.getHolder().match(alice));
        IO.println("holder is Bob   : " + ac.getHolder().match(bob));
        IO.println("public key in AC: none, " + alice.getEncoded().length
            + "-byte certificate of Alice needed");
    }
}
