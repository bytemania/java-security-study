package com.crypto.ch5;

/** Multiplication in GF(2^8) step by step, with the example of the AES standard: 57 * 83 = c1. */
public class GfMultiply {
    static void main() {
        int a = 0x57, b = 0x83;
        IO.println("a = %02x = %s, b = %02x = %s".formatted(a, poly(a), b, poly(b)));
        int product = 0;
        int shifted = a;                                     // a * x^i, reduced
        for (int i = 0; i < 8; i++) {
            if ((b >> i & 1) == 1) {
                product ^= shifted;                          // add (XOR) a * x^i
                IO.println("bit %d of b is 1: add a*x^%d = %02x, sum = %02x".formatted(i, i, shifted, product));
            }
            shifted = xtime(shifted);
        }
        IO.println("57 * 83 = %02x".formatted(product));
    }

    /** Multiply by x: shift left, and reduce with x^8 + x^4 + x^3 + x + 1 (0x11b) on overflow. */
    static int xtime(int v) {
        v <<= 1;
        return (v & 0x100) != 0 ? v ^ 0x11b : v;
    }

    static String poly(int v) {
        StringBuilder s = new StringBuilder();
        for (int i = 7; i >= 0; i--) {
            if ((v >> i & 1) == 1) {
                s.append(s.length() == 0 ? "" : " + ").append(i == 0 ? "1" : i == 1 ? "x" : "x^" + i);
            }
        }
        return s.toString();
    }
}
