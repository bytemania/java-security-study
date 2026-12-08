package com.crypto.ch1;

import java.security.Provider;
import java.security.Security;
import java.util.TreeSet;

public class InspectProvidersDemo {
    private static final String ALIAS_PREFIX = "Alg.Alias.";

    static void main() {
        for (Provider provider : Security.getProviders()) {
            IO.println("=== " + provider.getName() + ": " + provider.getInfo());
            printCapabilities(provider);
        }
    }

    private static void printCapabilities(Provider provider) {
        // Sorted copy of the property names, for a stable output
        for (String key : new TreeSet<>(provider.stringPropertyNames())) {
            // Skip provider metadata and service attributes
            if (key.startsWith("Provider.") || key.contains(" ")) {
                continue;
            }

            boolean isAlias = key.startsWith(ALIAS_PREFIX);
            String entry = isAlias ? key.substring(ALIAS_PREFIX.length()) : key;

            int dotIndex = entry.indexOf('.');
            if (dotIndex > 0) {
                String serviceName = entry.substring(0, dotIndex);
                String algorithmName = entry.substring(dotIndex + 1);
                String target = isAlias
                    ? " (alias for " + provider.getProperty(key) + ")"
                    : "";
                IO.println("  " + serviceName + ": " + algorithmName + target);
            }
        }
    }
}
