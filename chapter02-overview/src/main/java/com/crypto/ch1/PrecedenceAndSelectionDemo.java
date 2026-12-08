package com.crypto.ch1;

import java.security.MessageDigest;
import java.security.Security;
import javax.crypto.Cipher;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class PrecedenceAndSelectionDemo {
    static void main() throws Exception {
        // Appends Bouncy Castle ("BC") to the end of the JVM precedence list
        Security.addProvider(new BouncyCastleProvider());

        // 1. Implicit selection: resolves via JVM precedence (typically "SUN")
        MessageDigest defaultMd = MessageDigest.getInstance("SHA-256");
        IO.println("Default SHA-256 Provider : " + defaultMd.getProvider().getName());

        // 2. Explicit selection by provider name ("BC")
        MessageDigest bcMd = MessageDigest.getInstance("SHA-256", "BC");
        IO.println("Explicit SHA-256 Provider: " + bcMd.getProvider().getName());

        // 3. Explicit selection by passing a Provider instance directly
        Cipher cipher = Cipher.getInstance(
            "Blowfish/CBC/PKCS5Padding", new BouncyCastleProvider());
        IO.println("Instance Cipher Provider : " + cipher.getProvider().getName());
    }
}
