package com.crypto.asn1;

import com.crypto.asn1.network.NodeRunner;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Provider;
import java.security.Security;

public final class Main {

    private Main() {}

    /** Registers Bouncy Castle (a no-op if already registered) and returns it. */
    static Provider registerProvider() {
        Security.addProvider(new BouncyCastleProvider());
        return Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
    }

    public static void main(String[] args) throws Exception {
        Provider provider = registerProvider();
        System.out.println("Provider: " + provider.getName());
        System.out.println("Version:  " + provider.getVersionStr());
        System.out.println("Info:     " + provider.getInfo());

        // Chapter 1.7 tutorial: send a profile as DER and BER over a socket.
        new NodeRunner().main();
    }
}
