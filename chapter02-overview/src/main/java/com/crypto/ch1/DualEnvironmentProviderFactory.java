package com.crypto.ch1;

import java.security.Provider;
import java.security.Security;
import javax.crypto.Cipher;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

public class DualEnvironmentProviderFactory {

    /**
     * Registers and returns either BCFIPS (approved-only or general) or standard BC
     * based on environment configuration, keeping downstream protocol code identical.
     */
    public static Provider initCryptoProvider(boolean fipsRequired, boolean approvedOnly) throws Exception {
        Provider provider;

        if (fipsRequired) {
            // Load BouncyCastleFipsProvider reflectively so non-FIPS builds still compile
            // without requiring both bcprov and bc-fips on the same classpath.
            Class<?> fipsClass = Class.forName(
                "org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider");

            if (approvedOnly) {
                // Approved-only mode: blocks non-FIPS algorithms (e.g., ChaCha20, MD5)
                // The method exists only in bc-fips, hence reflection again.
                Class.forName("org.bouncycastle.crypto.CryptoServicesRegistrar")
                    .getMethod("setApprovedOnlyMode", boolean.class)
                    .invoke(null, true);
            }
            // Configure HYBRID entropy pool on construction
            provider = (Provider) fipsClass
                .getConstructor(String.class)
                .newInstance("C:HYBRID;ENABLE{ALL};");
        } else {
            Class<?> bcClass = Class.forName(
                "org.bouncycastle.jce.provider.BouncyCastleProvider");
            provider = (Provider) bcClass.getDeclaredConstructor().newInstance();
        }

        if (Security.getProvider(provider.getName()) == null) {
            Security.addProvider(provider);
        }
        return provider;
    }

    static void main() throws Exception {
        boolean fipsMode = Boolean.getBoolean("app.crypto.fips");
        Provider activeProvider = initCryptoProvider(fipsMode, fipsMode);

        // Downstream JCA and .jcajce operator code works identically in both modes
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", activeProvider);
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder()
                .setProvider(activeProvider)
                .build();

        IO.println("Active Provider : " + activeProvider.getName());
        IO.println("Cipher Algorithm: " + cipher.getAlgorithm());
    }
}
