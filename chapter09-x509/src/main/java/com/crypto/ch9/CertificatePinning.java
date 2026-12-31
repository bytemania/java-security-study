package com.crypto.ch9;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** A man in the middle with a rogue trusted CA, stopped by public key pinning. */
class CertificatePinning {
    static final char[] PW = "changeit".toCharArray();

    /** A pin: "sha256/" and the Base64 of the SHA-256 of the SubjectPublicKeyInfo. */
    static String pin(PublicKey key) throws Exception {
        return "sha256/" + Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
    }

    /** Runs the normal PKIX checks, then requires a pinned key in the valid path. */
    static class PinningTrustManager extends X509ExtendedTrustManager {
        final X509ExtendedTrustManager pkix;
        final Set<String> pins;

        PinningTrustManager(X509ExtendedTrustManager pkix, Set<String> pins) {
            this.pkix = pkix;
            this.pins = pins;
        }

        void checkPins(X509Certificate[] sent) throws CertificateException {
            try {
                for (Certificate c : validPath(sent)) {
                    if (pins.contains(pin(c.getPublicKey()))) {
                        return;
                    }
                }
            } catch (Exception e) {
                throw new CertificateException(e);
            }
            throw new CertificateException("no pinned public key in the path");
        }

        /** The path from the server's certificate to a root, without extras. */
        List<Certificate> validPath(X509Certificate[] sent) throws Exception {
            Set<TrustAnchor> anchors = new HashSet<>();
            for (X509Certificate root : pkix.getAcceptedIssuers()) {
                anchors.add(new TrustAnchor(root, null));
            }
            X509CertSelector server = new X509CertSelector();
            server.setCertificate(sent[0]);
            PKIXBuilderParameters params = new PKIXBuilderParameters(anchors, server);
            params.addCertStore(CertStore.getInstance("Collection",
                new CollectionCertStoreParameters(List.of(sent))));
            params.setRevocationEnabled(false);  // the trust manager's task
            PKIXCertPathBuilderResult result = (PKIXCertPathBuilderResult)
                CertPathBuilder.getInstance("PKIX").build(params);
            List<Certificate> path =
                new ArrayList<>(result.getCertPath().getCertificates());
            path.add(result.getTrustAnchor().getTrustedCert());
            return path;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType,
                Socket socket) throws CertificateException {
            pkix.checkServerTrusted(chain, authType, socket);  // chain and host name
            checkPins(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType,
                SSLEngine engine) throws CertificateException {
            pkix.checkServerTrusted(chain, authType, engine);
            checkPins(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType)
                throws CertificateException {
            pkix.checkServerTrusted(chain, authType);
            checkPins(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType,
                Socket socket) throws CertificateException {
            pkix.checkClientTrusted(chain, authType, socket);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType,
                SSLEngine engine) throws CertificateException {
            pkix.checkClientTrusted(chain, authType, engine);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType)
                throws CertificateException {
            pkix.checkClientTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return pkix.getAcceptedIssuers();
        }
    }

    static KeyPair ecKeys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }

    static X509Certificate issue(String subject, PublicKey key, String issuer,
            PrivateKey signer, boolean ca) throws Exception {
        Instant now = Instant.now();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
            new X500Name(issuer), new BigInteger(159, new SecureRandom()),
            Date.from(now.minusSeconds(60)), Date.from(now.plus(Duration.ofDays(90))),
            new X500Name(subject), key);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        if (!ca) {
            b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(
                new GeneralName(GeneralName.dNSName, "www.example.com")));
        }
        return new JcaX509CertificateConverter().getCertificate(
            b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(signer)));
    }

    /** A TLS server with the given key and chain; returns its port. */
    static int server(PrivateKey key, X509Certificate... chain) throws Exception {
        // a PKCS12 store refuses the attacker's false chain; JKS does not check it
        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null, null);
        ks.setKeyEntry("server", key, PW, chain);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(
            KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PW);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, null);
        SSLServerSocket listener = (SSLServerSocket) ctx.getServerSocketFactory()
            .createServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread.ofVirtual().start(() -> {
            while (true) {
                try (SSLSocket s = (SSLSocket) listener.accept()) {
                    s.startHandshake();
                } catch (IOException e) {
                    // the client refused the certificate
                }
            }
        });
        return listener.getLocalPort();
    }

    /** A client that trusts the given roots, and checks pins if there are any. */
    static SSLContext client(Set<String> pins, X509Certificate... roots)
            throws Exception {
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        for (X509Certificate root : roots) {
            trust.setCertificateEntry(root.getSubjectX500Principal().getName(), root);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(trust);
        X509ExtendedTrustManager pkix =
            (X509ExtendedTrustManager) tmf.getTrustManagers()[0];
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, new TrustManager[] {
            pins.isEmpty() ? pkix : new PinningTrustManager(pkix, pins)}, null);
        return ctx;
    }

    /** Connects to the port as if it were www.example.com. */
    static String connect(SSLContext ctx, int port) {
        try (Socket raw = new Socket(InetAddress.getLoopbackAddress(), port);
             SSLSocket s = (SSLSocket) ctx.getSocketFactory()
                 .createSocket(raw, "www.example.com", port, true)) {
            SSLParameters p = s.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");
            s.setSSLParameters(p);
            s.startHandshake();
            return "accepted";
        } catch (IOException e) {
            Throwable cause = e;
            while (cause.getCause() != null) {
                cause = cause.getCause();
            }
            return "rejected: " + cause.getMessage();
        }
    }

    static void main() throws Exception {
        // the real chain: root -> issuing CA -> www.example.com
        KeyPair rootKeys = ecKeys();
        KeyPair caKeys = ecKeys();
        KeyPair serverKeys = ecKeys();
        X509Certificate root = issue("CN=Notes Root CA", rootKeys.getPublic(),
            "CN=Notes Root CA", rootKeys.getPrivate(), true);
        X509Certificate ca = issue("CN=Notes Issuing CA", caKeys.getPublic(),
            "CN=Notes Root CA", rootKeys.getPrivate(), true);
        X509Certificate server = issue("CN=www.example.com", serverKeys.getPublic(),
            "CN=Notes Issuing CA", caKeys.getPrivate(), false);
        int genuine = server(serverKeys.getPrivate(), server, ca);

        // the attacker's proxy: its own CA signs a certificate for the same name
        KeyPair evilRoot = ecKeys();
        KeyPair evilKeys = ecKeys();
        X509Certificate rogue = issue("CN=Inspection Proxy CA", evilRoot.getPublic(),
            "CN=Inspection Proxy CA", evilRoot.getPrivate(), true);
        X509Certificate fake = issue("CN=www.example.com", evilKeys.getPublic(),
            "CN=Inspection Proxy CA", evilRoot.getPrivate(), false);
        int attacker = server(evilKeys.getPrivate(), fake, rogue);
        // the real CA's certificate is public: the attacker appends it as a decoy
        int decoy = server(evilKeys.getPrivate(), fake, rogue, ca);

        // pin the issuing CA's key, and a backup key kept offline for a new CA
        Set<String> pins = Set.of(pin(caKeys.getPublic()), pin(ecKeys().getPublic()));
        IO.println("pin of the issuing CA: " + pin(caKeys.getPublic()));

        SSLContext clean = client(Set.of(), root);
        SSLContext infected = client(Set.of(), root, rogue);
        SSLContext pinned = client(pins, root, rogue);
        IO.println("trust store with the real root only");
        IO.println("  real server : " + connect(clean, genuine));
        IO.println("  attacker    : " + connect(clean, attacker));
        IO.println("rogue CA added to the trust store");
        IO.println("  real server : " + connect(infected, genuine));
        IO.println("  attacker    : " + connect(infected, attacker));
        IO.println("rogue CA added, issuing CA's key pinned");
        IO.println("  real server : " + connect(pinned, genuine));
        IO.println("  attacker    : " + connect(pinned, attacker));
        IO.println("  with decoy  : " + connect(pinned, decoy));
    }
}
