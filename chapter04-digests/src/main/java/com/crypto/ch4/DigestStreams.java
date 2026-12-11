package com.crypto.ch4;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.DigestInputStream;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

/** Hash a large input without loading it into one calculation call. */
public class DigestStreams {
    static void main() throws Exception {
        byte[] data = new byte[1_000_000];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (i * 31);
        }

        byte[] oneShot = MessageDigest.getInstance("SHA-256").digest(data);

        // Reading: the digest is updated by every byte that passes through
        MessageDigest readDigest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new DigestInputStream(new ByteArrayInputStream(data), readDigest)) {
            byte[] buffer = new byte[8192];
            while (in.read(buffer) != -1) {
                // the application would use the bytes here
            }
        }

        // Writing: the same, for the bytes that are written
        MessageDigest writeDigest = MessageDigest.getInstance("SHA-256");
        try (OutputStream out = new DigestOutputStream(OutputStream.nullOutputStream(), writeDigest)) {
            out.write(data);
        }

        IO.println("one shot: " + HexFormat.of().formatHex(oneShot));
        IO.println("read    : " + HexFormat.of().formatHex(readDigest.digest()));
        IO.println("same    : " + Arrays.equals(oneShot, writeDigest.digest()));
    }
}
