package com.crypto.ch3;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Random;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.util.encoders.Hex;

/**
 * What a receiver reveals when a CBC message has been modified, with and
 * without authentication. Fixed keys are for demonstrations only.
 */
public class PaddingFailures {
    /** A second key, used only for the MAC. */
    private static final SecretKeySpec MAC_KEY = new SecretKeySpec(
            Hex.decode("0f0e0d0c0b0a09080706050403020100"), "HmacSHA256");

    static void main() throws Exception {
        IvParameterSpec iv = new IvParameterSpec(Demo.IV);
        Cipher cbc = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cbc.init(Cipher.ENCRYPT_MODE, Demo.KEY, iv);
        byte[] plain = cbc.doFinal(Demo.UNALIGNED);
        byte[] sealed = seal(Demo.UNALIGNED);

        IO.println("untouched sealed message: "
                + open(sealed).length + " bytes accepted");

        Random random = new Random(1);
        int badPadding = 0, accepted = 0, rejected = 0;
        for (int trial = 0; trial < 1000; trial++) {
            // plain CBC: flip one bit anywhere in the ciphertext
            byte[] copy = plain.clone();
            copy[random.nextInt(copy.length)] ^= (byte) (1 << random.nextInt(8));
            cbc.init(Cipher.DECRYPT_MODE, Demo.KEY, iv);
            try {
                cbc.doFinal(copy);
                accepted++;
            } catch (BadPaddingException e) {
                badPadding++;
            }

            // encrypt-then-MAC: flip one bit anywhere in the sealed message
            copy = sealed.clone();
            copy[random.nextInt(copy.length)] ^= (byte) (1 << random.nextInt(8));
            try {
                open(copy);
            } catch (GeneralSecurityException e) {
                rejected++;
            }
        }
        IO.println("1000 modified messages, plain CBC:");
        IO.println("  padding error           " + badPadding);
        IO.println("  accepted, wrong content " + accepted);
        IO.println("1000 modified messages, encrypt-then-MAC:");
        IO.println("  rejected, same error    " + rejected);
    }

    /** Output layout: IV, then ciphertext, then HMAC over both. */
    static byte[] seal(byte[] message) throws GeneralSecurityException {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, new IvParameterSpec(iv));
        byte[] body = concat(iv, cipher.doFinal(message));
        return concat(body, hmac(body));
    }

    /** Checks the MAC first; every failure looks the same from outside. */
    static byte[] open(byte[] sealed) throws GeneralSecurityException {
        try {
            int split = sealed.length - 32;
            byte[] body = Arrays.copyOf(sealed, split);
            byte[] tag = Arrays.copyOfRange(sealed, split, sealed.length);
            if (!MessageDigest.isEqual(hmac(body), tag)) { // constant time
                throw new GeneralSecurityException();
            }
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, Demo.KEY,
                    new IvParameterSpec(Arrays.copyOf(body, 16)));
            return cipher.doFinal(body, 16, body.length - 16);
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new GeneralSecurityException("message rejected");
        }
    }

    private static byte[] hmac(byte[] data) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(MAC_KEY);
        return mac.doFinal(data);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
