package com.crypto.ch1;

import java.util.HexFormat;
import java.util.Random;

public class PredictableSeedDemo {
    static void main() {
        long seed = 1_700_000_000_000L; // e.g. a start-up timestamp
        IO.println("Victim  : " + key(seed));
        IO.println("Attacker: " + key(seed));
    }

    // WRONG on purpose: never create keys with java.util.Random
    private static String key(long seed) {
        byte[] key = new byte[16];
        new Random(seed).nextBytes(key);
        return HexFormat.of().formatHex(key);
    }
}
