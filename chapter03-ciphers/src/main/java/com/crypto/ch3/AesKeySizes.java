package com.crypto.ch3;

import java.security.Security;
import javax.crypto.KeyGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Default and explicit AES key sizes in the JDK and in Bouncy Castle. */
public class AesKeySizes {
    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        for (String provider : new String[] {"SunJCE", "BC"}) {
            KeyGenerator byDefault = KeyGenerator.getInstance("AES", provider);
            IO.println("%-6s default:  AES-%d".formatted(provider, bits(byDefault)));

            // Name the size: the default depends on the provider and its version
            KeyGenerator explicit = KeyGenerator.getInstance("AES", provider);
            explicit.init(256);
            IO.println("%-6s explicit: AES-%d".formatted(provider, bits(explicit)));
        }
    }

    static int bits(KeyGenerator generator) {
        return generator.generateKey().getEncoded().length * 8;
    }
}
