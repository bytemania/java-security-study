package com.crypto.ch10;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.File;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Collections;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** Loads key stores and trust stores in code, for a mutual TLS server and client. */
class LoadStores {
    static final char[] PW = "changeit".toCharArray();

    /** Opens a key store file; the JDK detects its type (PKCS12 or JKS). */
    static KeyStore load(String file) throws Exception {
        return KeyStore.getInstance(new File(file), PW);
    }

    /** Key managers: who am I. PKIX picks a valid key that suits the peer. */
    static KeyManager[] keyManagers(KeyStore keys) throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(keys, PW);
        return kmf.getKeyManagers();
    }

    /** Trust managers: whom do I believe. A null store means the default one. */
    static TrustManager[] trustManagers(KeyStore anchors) throws Exception {
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(anchors);
        return tmf.getTrustManagers();
    }

    /** A new trust store: the default roots, plus the entries of another store. */
    static KeyStore withDefaultRoots(KeyStore extra) throws Exception {
        KeyStore all = KeyStore.getInstance("PKCS12");
        all.load(null, null);
        X509TrustManager defaults = (X509TrustManager) trustManagers(null)[0];
        for (X509Certificate root : defaults.getAcceptedIssuers()) {
            all.setCertificateEntry("default-" + all.size(), root);
        }
        for (String alias : Collections.list(extra.aliases())) {
            all.setCertificateEntry(alias, extra.getCertificate(alias));
        }
        return all;
    }

    static SSLContext context(KeyManager[] keys, TrustManager[] trust)
            throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(keys, trust, null);
        return ctx;
    }

    static void main() throws Exception {
        // the server: its key in server.p12, the client certificates it trusts
        SSLContext serverCtx = context(keyManagers(load("server.p12")),
            trustManagers(load("clients.p12")));
        // the client: its key in client.p12, the default roots and trust.p12
        KeyStore clientTrust = withDefaultRoots(load("trust.p12"));
        IO.println("client trust anchors: " + clientTrust.size());
        SSLContext clientCtx = context(keyManagers(load("client.p12")),
            trustManagers(clientTrust));

        HttpsServer server = HttpsServer.create(
            new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(serverCtx) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters p = getSSLContext().getDefaultSSLParameters();
                p.setNeedClientAuth(true);
                params.setSSLParameters(p);
            }
        });
        server.createContext("/", exchange -> {
            String client = ((HttpsExchange) exchange).getSSLSession()
                .getPeerPrincipal().getName();
            byte[] body = ("hello, " + client).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();

        URI uri = URI.create("https://localhost:" + server.getAddress().getPort());
        HttpClient.Builder builder = HttpClient.newBuilder().sslContext(clientCtx);
        try (HttpClient client = builder.build()) {
            HttpResponse<String> r = client.send(HttpRequest.newBuilder(uri).build(),
                HttpResponse.BodyHandlers.ofString());
            IO.println("status " + r.statusCode() + ": " + r.body());
            IO.println("server: " + r.sslSession().orElseThrow()
                .getPeerPrincipal().getName());
        } finally {
            server.stop(0);
        }
    }
}
