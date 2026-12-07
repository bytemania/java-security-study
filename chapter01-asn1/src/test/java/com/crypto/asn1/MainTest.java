package com.crypto.asn1;

import org.junit.jupiter.api.Test;

import java.security.Provider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class MainTest {

    @Test
    void bouncyCastleProviderLoads() {
        Provider provider = Main.registerProvider();

        assertNotNull(provider);
        assertEquals("BC", provider.getName());
    }
}
