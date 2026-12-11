package com.crypto.ch4;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

/** Hashing two fields by simply joining them is ambiguous; a length prefix fixes that. */
public class AmbiguousConcat {
    static void main() throws Exception {
        IO.println("joined, \"ab\" + \"c\" : " + joined("ab", "c"));
        IO.println("joined, \"a\" + \"bc\" : " + joined("a", "bc"));
        IO.println("prefixed, \"ab\" + \"c\": " + prefixed("ab", "c"));
        IO.println("prefixed, \"a\" + \"bc\": " + prefixed("a", "bc"));
    }

    static String joined(String first, String second) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(first.getBytes(StandardCharsets.UTF_8));
        sha.update(second.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(sha.digest()).substring(0, 16) + "...";
    }

    static String prefixed(String first, String second) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        for (String field : new String[] {first, second}) {
            byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
            sha.update(ByteBuffer.allocate(4).putInt(bytes.length).array());   // length first
            sha.update(bytes);
        }
        return HexFormat.of().formatHex(sha.digest()).substring(0, 16) + "...";
    }
}
