package com.crypto.ch3;

import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.imageio.ImageIO;

/**
 * Encrypts the picture stored in the resources with each mode and writes the
 * results as pictures. The folder defaults to build/images of this module.
 */
public class ImageEncryptionRunner {
    private static final String RESOURCE = "/images/lenna.png";

    static void main(String[] args) throws Exception {
        ImageEncryption.folder = new File(args.length > 0 ? args[0] : "build/images");
        if (!ImageEncryption.folder.isDirectory() && !ImageEncryption.folder.mkdirs()) {
            throw new IOException("Cannot create " + ImageEncryption.folder);
        }

        byte[] picture = ImageEncryption.pixels(load());
        IvParameterSpec iv = new IvParameterSpec(Demo.IV);
        IvParameterSpec nonce = new IvParameterSpec(Demo.NONCE);

        ImageEncryption.save("original", picture);
        ImageEncryption.save("ecb", ImageEncryption.encrypt("AES/ECB/NoPadding", picture, null));
        ImageEncryption.save("cbc", ImageEncryption.encrypt("AES/CBC/NoPadding", picture, iv));
        ImageEncryption.save("cfb", ImageEncryption.encrypt("AES/CFB/NoPadding", picture, iv));
        ImageEncryption.save("ofb", ImageEncryption.encrypt("AES/OFB/NoPadding", picture, iv));
        byte[] ctr = ImageEncryption.encrypt("AES/CTR/NoPadding", picture, nonce);
        ImageEncryption.save("ctr", ctr);
        ImageEncryption.save("gcm", ImageEncryption.encryptGcm(picture));
        ImageEncryption.save("chacha", ImageEncryption.chacha(picture, nonce));

        // Decryption restores the picture exactly
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding", "BC");
        cipher.init(Cipher.DECRYPT_MODE, Demo.KEY, nonce);
        ImageEncryption.save("decrypted", cipher.doFinal(ctr));

        IO.println("Images written to " + ImageEncryption.folder.getAbsolutePath());
    }

    /** Reads the resource, crops the centre to a square and scales it. */
    private static BufferedImage load() throws IOException {
        try (InputStream in = ImageEncryptionRunner.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IOException("Resource not found: " + RESOURCE);
            }
            BufferedImage source = ImageIO.read(in);
            int side = Math.min(source.getWidth(), source.getHeight());
            int x = (source.getWidth() - side) / 2;
            int y = (source.getHeight() - side) / 2;

            BufferedImage scaled = new BufferedImage(ImageEncryption.SIZE,
                    ImageEncryption.SIZE, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = scaled.createGraphics();
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION,
                    RenderingHints.VALUE_INTERPOLATION_BICUBIC);
            g.drawImage(source, 0, 0, ImageEncryption.SIZE, ImageEncryption.SIZE,
                    x, y, x + side, y + side, null);
            g.dispose();
            return scaled;
        }
    }
}
