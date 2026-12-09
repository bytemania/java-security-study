package com.crypto.ch3;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.File;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.imageio.ImageIO;

/** Encrypts the raw pixels of a picture and saves the result as a picture. */
public class ImageEncryption {
    static final int SIZE = 320;
    static File folder;

    static void main(String[] args) throws Exception {
        folder = new File(args[0]);
        byte[] picture = pixels(lock());
        byte[] message = pixels(word());
        IvParameterSpec iv = new IvParameterSpec(Demo.IV);
        IvParameterSpec nonce = new IvParameterSpec(Demo.NONCE);

        save("original", picture);
        save("ecb", encrypt("AES/ECB/NoPadding", picture, null));
        save("cbc", encrypt("AES/CBC/NoPadding", picture, iv));
        save("cfb", encrypt("AES/CFB/NoPadding", picture, iv));
        save("ofb", encrypt("AES/OFB/NoPadding", picture, iv));
        byte[] ctr = encrypt("AES/CTR/NoPadding", picture, nonce);
        save("ctr", ctr);
        save("gcm", encryptGcm(picture));
        save("chacha", chacha(picture, nonce));

        // Decryption restores the picture exactly
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding", "BC");
        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, nonce);
        save("decrypted", cipher.doFinal(ctr));

        // WRONG on purpose: the same key and nonce for a second picture
        byte[] other = encrypt("AES/CTR/NoPadding", message, nonce);
        byte[] leak = new byte[ctr.length];
        for (int i = 0; i < leak.length; i++) {
            leak[i] = (byte) (ctr[i] ^ other[i]); // the key stream cancels out
        }
        save("message", message);
        save("reuse", leak);
        IO.println("Images written");
    }

    static byte[] encrypt(String name, byte[] data, IvParameterSpec iv)
            throws Exception {
        Cipher cipher = Cipher.getInstance(name, "BC");
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, iv);
        return cipher.doFinal(data);
    }

    static byte[] encryptGcm(byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY,
                new GCMParameterSpec(128, Demo.NONCE));
        return cipher.doFinal(data); // the tag at the end is not drawn
    }

    static byte[] chacha(byte[] data, IvParameterSpec nonce)
            throws Exception {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) key[i] = (byte) i;
        Cipher cipher = Cipher.getInstance("ChaCha7539", "BC");
        cipher.init(Cipher.ENCRYPT_MODE,
                new SecretKeySpec(key, "ChaCha7539"), nonce);
        return cipher.doFinal(data);
    }

    /** Four bytes per pixel, so one AES block covers exactly four pixels. */
    static byte[] pixels(BufferedImage image) {
        byte[] out = new byte[SIZE * SIZE * 4];
        for (int i = 0; i < SIZE * SIZE; i++) {
            int rgb = image.getRGB(i % SIZE, i / SIZE);
            out[4 * i] = (byte) (rgb >> 16);
            out[4 * i + 1] = (byte) (rgb >> 8);
            out[4 * i + 2] = (byte) rgb;
        }
        return out;
    }

    static void save(String name, byte[] data) throws Exception {
        BufferedImage image = new BufferedImage(SIZE, SIZE,
                BufferedImage.TYPE_INT_RGB);
        for (int i = 0; i < SIZE * SIZE; i++) {
            image.setRGB(i % SIZE, i / SIZE, (data[4 * i] & 0xff) << 16
                    | (data[4 * i + 1] & 0xff) << 8 | data[4 * i + 2] & 0xff);
        }
        ImageIO.write(image, "png", new File(folder, name + ".png"));
    }

    private static BufferedImage lock() {
        BufferedImage image = new BufferedImage(SIZE, SIZE,
                BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        g.setColor(Color.WHITE);
        g.fillRect(0, 0, SIZE, SIZE);
        g.setColor(new Color(70, 70, 80));
        g.setStroke(new BasicStroke(28));
        g.drawArc(90, 35, 140, 150, 0, 180);
        g.drawLine(90, 110, 90, 160);
        g.drawLine(230, 110, 230, 160);
        g.setColor(new Color(240, 170, 30));
        g.fillRoundRect(55, 140, 210, 160, 30, 30);
        g.setColor(new Color(40, 40, 50));
        g.fillOval(137, 180, 46, 46);
        g.fillRect(149, 210, 22, 55);
        g.dispose();
        return image;
    }

    private static BufferedImage word() {
        BufferedImage image = new BufferedImage(SIZE, SIZE,
                BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        g.setColor(Color.WHITE);
        g.fillRect(0, 0, SIZE, SIZE);
        g.setColor(Color.BLACK);
        g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 72));
        g.drawString("SECRET", 4, 90);
        g.dispose();
        return image;
    }
}
