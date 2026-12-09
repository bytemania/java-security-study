package com.crypto.ch3;

/** The ChaCha quarter round, checked with the RFC 8439 section 2.1.1 values. */
public class ChaChaQuarterRound {
    static void main() {
        int[] s = {0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567};
        quarterRound(s, 0, 1, 2, 3);
        IO.println("a=%08x b=%08x c=%08x d=%08x".formatted(s[0], s[1], s[2], s[3]));
    }

    static void quarterRound(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] ^ s[c], 7);
    }
}
