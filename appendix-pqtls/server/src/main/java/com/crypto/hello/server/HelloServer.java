package com.crypto.hello.server;

import jakarta.servlet.http.HttpServletRequest;
import java.security.Security;
import java.security.cert.X509Certificate;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.tomcat.TomcatConnectorCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** A Spring Boot server that answers a hello over mutual TLS 1.3. */
@SpringBootApplication
@RestController
class HelloServer {

    static void main(String[] args) {
        if (Boolean.getBoolean("bcjsse")) {      // -Dbcjsse=true: TLS from BC
            Security.insertProviderAt(new BouncyCastleJsseProvider(), 1);
            Security.addProvider(new BouncyCastleProvider());   // last, not first
        }
        SpringApplication.run(HelloServer.class, args);
    }

    /** The key exchange groups that the server accepts, such as X25519MLKEM768. */
    @Bean
    @ConditionalOnProperty("hello.groups")
    TomcatConnectorCustomizer namedGroups(@Value("${hello.groups}") String groups) {
        return connector -> {
            for (SSLHostConfig host : connector.findSslHostConfigs()) {
                host.setGroups(groups);
            }
        };
    }

    /** Tomcat copies the key to a store in memory: make it a BC store, not JKS. */
    @Bean
    @Profile("pq")
    TomcatConnectorCustomizer keepBouncyCastleKeys() {
        return connector -> {
            for (SSLHostConfig host : connector.findSslHostConfigs()) {
                for (SSLHostConfigCertificate cert : host.getCertificates()) {
                    cert.setCertificateKeystoreType("PKCS12");
                    cert.setCertificateKeystoreProvider("BC");
                }
            }
        };
    }

    @PostMapping("/hello")
    public String hello(@RequestBody String text, HttpServletRequest request) {
        X509Certificate client = ((X509Certificate[]) request.getAttribute(
            "jakarta.servlet.request.X509Certificate"))[0];
        Object protocol = request.getAttribute(
            "org.apache.tomcat.util.net.secure_protocol_version");
        Object suite = request.getAttribute("jakarta.servlet.request.cipher_suite");
        return "Hello, " + client.getSubjectX500Principal().getName()
            + " (" + client.getSigAlgName() + ")! You said: " + text
            + "\n" + protocol + ", " + suite + ", server TLS provider: "
            + Security.getProviders("SSLContext.TLS")[0].getName();
    }
}
