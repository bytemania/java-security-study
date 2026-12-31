package com.crypto.ch1;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordingFile;

/** Finds the algorithms a program uses, with JDK Flight Recorder events. */
class CryptoInventory {

    // algorithm names that Shor's algorithm breaks
    static final Set<String> SHOR = Set.of("RSA", "EC", "DSA", "DiffieHellman",
        "DH", "ECDH", "XDH", "DHKEM", "EdDSA", "Ed25519", "Ed448", "X25519",
        "X448");

    static void workload() throws Exception {
        KeyPair rsa = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(rsa.getPrivate());
        s.update(new byte[] { 1 });
        s.sign();
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        KeyPair ecKeys = ec.generateKeyPair();
        Signature e = Signature.getInstance("SHA256withECDSA");
        e.initSign(ecKeys.getPrivate());
        e.update(new byte[] { 1 });
        e.sign();
        KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        MessageDigest.getInstance("SHA-256").digest(new byte[] { 1 });
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, KeyGenerator.getInstance("AES")
            .generateKey(), new GCMParameterSpec(128, new byte[12]));
        c.doFinal(new byte[] { 1 });
    }

    static void main() throws Exception {
        Path file = Files.createTempFile("inv", ".jfr");
        try (Recording r = new Recording()) {
            r.enable("jdk.SecurityProviderService").withStackTrace();
            r.start();
            workload();
            r.stop();
            r.dump(file);
        }
        Map<String, String> found = new TreeMap<>();
        for (RecordedEvent ev : RecordingFile.readAllEvents(file)) {
            String key = ev.getString("type") + " " + ev.getString("algorithm");
            found.put(key, ev.getString("provider"));
        }
        IO.println("%-30s %-10s %s".formatted("service and algorithm", "provider",
            "quantum-vulnerable"));
        found.forEach((k, v) -> {
            String alg = k.substring(k.indexOf(' ') + 1);
            // also RSA/ECB/OAEP..., RSASSA-PSS, SHA256withRSAandMGF1, ...
            boolean shor = SHOR.contains(alg) || alg.startsWith("RSA")
                || alg.matches(".*with(RSA|ECDSA|DSA).*");
            IO.println("%-30s %-10s %s".formatted(k, v, shor ? "yes (Shor)" : ""));
        });
        Files.delete(file);
    }
}
