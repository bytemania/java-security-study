package com.crypto.ch1;

import java.security.Provider;
import java.security.Security;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeSet;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;

/** Which provider offers which post-quantum algorithm family, and for what. */
public class PqServices {
    // family name -> pattern that matches its algorithm names
    static final Map<String, String> FAMILIES = new LinkedHashMap<>();
    static {
        FAMILIES.put("ML-KEM", "ML-KEM(-\\d+)?");
        FAMILIES.put("ML-DSA", "ML-DSA(-\\d+)?");
        FAMILIES.put("SLH-DSA", "SLH-DSA(-.*)?");
        FAMILIES.put("LMS/HSS", "LMS|HSS/LMS");
        FAMILIES.put("XMSS", "XMSS|XMSSMT");
        FAMILIES.put("Falcon", "FALCON(-\\d+)?");
        FAMILIES.put("HQC", "HQC(-\\d+)?");
        FAMILIES.put("hybrid KEM", "MLKEM\\d+-.*");
        FAMILIES.put("composite", "MLDSA\\d+-.*");
    }

    static void main() {
        Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastlePQCProvider());

        IO.println("%-8s %-11s %s".formatted("Provider", "Family", "Services"));
        for (Provider p : Security.getProviders()) {
            for (Map.Entry<String, String> f : FAMILIES.entrySet()) {
                TreeSet<String> types = new TreeSet<>();
                for (Provider.Service s : p.getServices()) {
                    if (s.getAlgorithm().matches(f.getValue())) {
                        types.add(s.getType());
                    }
                }
                if (!types.isEmpty()) {
                    IO.println("%-8s %-11s %s".formatted(
                            p.getName(), f.getKey(), String.join(", ", types)));
                }
            }
        }
    }
}
