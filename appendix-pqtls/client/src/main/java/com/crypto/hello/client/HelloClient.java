package com.crypto.hello.client;

import java.security.Security;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.restclient.autoconfigure.RestClientSsl;
import org.springframework.context.annotation.Bean;
import org.springframework.web.client.RestClient;

/** A Spring Boot client that sends a hello over mutual TLS 1.3. */
@SpringBootApplication
class HelloClient {

    static void main(String[] args) {
        if (Boolean.getBoolean("bcjsse")) {      // -Dbcjsse=true: TLS from BC
            Security.insertProviderAt(new BouncyCastleJsseProvider(), 1);
            Security.addProvider(new BouncyCastleProvider());   // last, not first
        }
        SpringApplication.run(HelloClient.class, args);
    }

    @Bean
    ApplicationRunner sayHello(RestClient.Builder builder, RestClientSsl ssl,
            @Value("${hello.url}") String url) {
        return args -> {
            RestClient client = builder.baseUrl(url)
                .apply(ssl.fromBundle("client"))     // key store and trust store
                .build();
            String reply = client.post().uri("/hello")
                .body("Hello from the client")
                .retrieve()
                .body(String.class);
            IO.println(reply);
        };
    }
}
