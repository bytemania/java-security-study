package com.crypto.ch5;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.bouncycastle.crypto.macs.Poly1305;
import org.bouncycastle.crypto.params.KeyParameter;

/** Poly1305 written out with BigInteger (educational only), checked against RFC 8439 and Bouncy Castle. */
public class Poly1305ByHand {
    static final BigInteger P = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5));   // 2^130 - 5

    static void main() {
        // The example of RFC 8439, section 2.5.2
        byte[] key = Demo.HEX.parseHex(
                "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        byte[] msg = "Cryptographic Forum Research Group".getBytes(StandardCharsets.US_ASCII);

        byte[] mine = poly1305(key, msg);
        Poly1305 bc = new Poly1305();
        bc.init(new KeyParameter(key));
        bc.update(msg, 0, msg.length);
        byte[] theirs = new byte[16];
        bc.doFinal(theirs, 0);

        Demo.print("r clamped", toBytes(clampedR(key), 16));
        Demo.print("tag", mine);
        IO.println("same as Bouncy Castle: " + Arrays.equals(mine, theirs));
    }

    static byte[] poly1305(byte[] key, byte[] msg) {
        BigInteger r = clampedR(key);
        BigInteger s = fromBytes(Arrays.copyOfRange(key, 16, 32));
        BigInteger acc = BigInteger.ZERO;
        for (int i = 0; i < msg.length; i += 16) {
            byte[] block = Arrays.copyOfRange(msg, i, Math.min(i + 16, msg.length));
            byte[] withOne = Arrays.copyOf(block, block.length + 1);
            withOne[block.length] = 1;                                // add a 1 byte above the block
            acc = acc.add(fromBytes(withOne)).multiply(r).mod(P);    // acc = (acc + n) * r mod p
        }
        return toBytes(acc.add(s), 16);                               // tag = (acc + s) mod 2^128
    }

    /** r is the first 16 bytes of the key with 22 bits cleared ("clamped"). */
    static BigInteger clampedR(byte[] key) {
        byte[] r = Arrays.copyOf(key, 16);
        r[3] &= 15; r[7] &= 15; r[11] &= 15; r[15] &= 15;
        r[4] &= (byte) 252; r[8] &= (byte) 252; r[12] &= (byte) 252;
        return fromBytes(r);
    }

    static BigInteger fromBytes(byte[] littleEndian) {
        byte[] big = new byte[littleEndian.length];
        for (int i = 0; i < big.length; i++) {
            big[i] = littleEndian[littleEndian.length - 1 - i];
        }
        return new BigInteger(1, big);
    }

    static byte[] toBytes(BigInteger value, int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = value.shiftRight(8 * i).byteValue();             // lowest byte first
        }
        return out;
    }
}
