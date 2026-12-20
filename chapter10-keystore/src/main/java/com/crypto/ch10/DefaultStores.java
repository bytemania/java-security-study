package com.crypto.ch10;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;

/** A mutual TLS server and client that use only the default SSLContext. */
class DefaultStores {
    static void main() throws Exception {
        for (String p : new String[] {"keyStore", "trustStore"}) {
            String value = System.getProperty("javax.net.ssl." + p);
            IO.println("javax.net.ssl." + p + " = " + value);
        }
        SSLContext ctx = SSLContext.getDefault();  // reads the properties, once

        HttpsServer server = HttpsServer.create(
            new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(ctx) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters p = getSSLContext().getDefaultSSLParameters();
                p.setNeedClientAuth(true);                 // mutual TLS
                params.setSSLParameters(p);
            }
        });
        server.createContext("/", exchange -> {
            String client;
            try {
                client = ((HttpsExchange) exchange).getSSLSession()
                    .getPeerPrincipal().getName();
            } catch (SSLPeerUnverifiedException e) {
                client = "none";
            }
            byte[] body = ("hello, " + client).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();

        URI uri = URI.create("https://localhost:" + server.getAddress().getPort());
        try (HttpClient client = HttpClient.newHttpClient()) {  // default context
            HttpResponse<String> r = client.send(HttpRequest.newBuilder(uri).build(),
                HttpResponse.BodyHandlers.ofString());
            IO.println("status " + r.statusCode() + ": " + r.body());
            IO.println("server: " + r.sslSession().orElseThrow()
                .getPeerPrincipal().getName());
        } catch (IOException e) {
            Throwable c = e;
            while (c.getCause() != null) {
                c = c.getCause();
            }
            IO.println("failed: " + c.getMessage());
        } finally {
            server.stop(0);
        }
    }
}
