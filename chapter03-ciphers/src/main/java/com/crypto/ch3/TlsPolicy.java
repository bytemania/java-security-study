package com.crypto.ch3;

import java.security.Security;
import java.util.Arrays;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/** Which protocols does this JDK refuse, and which does it offer? */
public class TlsPolicy {
    static void main() throws Exception {
        IO.println("Disabled:");
        for (String entry : Security.getProperty("jdk.tls.disabledAlgorithms")
                .split(",\\s*")) {
            IO.println("  " + entry);
        }

        SSLParameters defaults =
                SSLContext.getDefault().getDefaultSSLParameters();
        IO.println("Protocols offered: "
                + Arrays.toString(defaults.getProtocols()));
        long cbc = Arrays.stream(defaults.getCipherSuites())
                .filter(suite -> suite.contains("_CBC_")).count();
        IO.println("Cipher suites offered: "
                + defaults.getCipherSuites().length + ", of which CBC: " + cbc);
    }
}
