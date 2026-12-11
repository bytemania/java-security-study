package com.crypto.ch4;

import java.security.MessageDigest;
import java.util.HexFormat;

/** Two different messages with the same MD5 digest, from the attack published in 2004. */
public class Md5Collision {
    static final String A =
            "d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f89"
          + "55ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5b"
          + "d8823e3156348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0"
          + "e99f33420f577ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70";
    static final String B =
            "d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f89"
          + "55ad340609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5b"
          + "d8823e3156348f5bae6dacd436c919c6dd53e23487da03fd02396306d248cda0"
          + "e99f33420f577ee8ce54b67080280d1ec69821bcb6a8839396f965ab6ff72a70";

    static void main() throws Exception {
        HexFormat hex = HexFormat.of();
        byte[] a = hex.parseHex(A);
        byte[] b = hex.parseHex(B);

        int different = 0;
        for (int i = 0; i < a.length; i++) {
            if (a[i] != b[i]) {
                different++;
            }
        }
        IO.println(a.length + " bytes each, " + different + " bytes differ");
        for (String name : new String[] {"MD5", "SHA-256"}) {
            MessageDigest digest = MessageDigest.getInstance(name);
            IO.println("%-8s A: %s".formatted(name, hex.formatHex(digest.digest(a))));
            IO.println("%-8s B: %s".formatted(name, hex.formatHex(digest.digest(b))));
        }
    }
}
