package com.crypto.ch1;

import java.security.DrbgParameters;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;

import static java.security.DrbgParameters.Capability.PR_AND_RESEED;

public class SecureRandomDemo {
    static void main() throws Exception {
        show("new SecureRandom()", new SecureRandom());
        show("getInstanceStrong()", SecureRandom.getInstanceStrong());

        SecureRandom drbg = SecureRandom.getInstance("DRBG",
                DrbgParameters.instantiation(256, PR_AND_RESEED,
                        "study-notes".getBytes(StandardCharsets.UTF_8)));
        show("Configured DRBG", drbg);
        IO.println(drbg.getParameters());
        drbg.reseed(); // mix in fresh entropy on demand
    }

    private static void show(String label, SecureRandom random) {
        byte[] iv = new byte[16];
        random.nextBytes(iv);
        IO.println(label + ": " + random.getAlgorithm()
                + " from " + random.getProvider().getName());
    }
}
