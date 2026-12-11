package com.crypto.ch4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

/** Find two inputs with the same first 32 bits of SHA-256: a collision of a 32-bit hash. */
public class BirthdayCollision {
    static void main() throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        Map<Integer, String> seen = new HashMap<>();
        for (int i = 0; ; i++) {
            String message = "message " + i;
            byte[] d = sha.digest(message.getBytes(StandardCharsets.UTF_8));
            int first32 = ((d[0] & 0xff) << 24) | ((d[1] & 0xff) << 16)
                        | ((d[2] & 0xff) << 8) | (d[3] & 0xff);
            String earlier = seen.put(first32, message);
            if (earlier != null) {
                IO.println("after " + (i + 1) + " tries (2^32 is 4294967296):");
                IO.println("  \"" + earlier + "\" and \"" + message + "\"");
                IO.println("  both start with " + HexFormat.of().toHexDigits(first32));
                return;
            }
        }
    }
}
