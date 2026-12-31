package com.crypto.ch1;

import java.security.MessageDigest;
import java.security.MessageDigestSpi;
import java.security.Provider;
import java.security.Security;
import java.util.HexFormat;

public class CustomProviderDemo {

    // 1. The engine: implements the SPI (toy XOR, NOT secure)
    public static final class XorDigest extends MessageDigestSpi {
        private byte state;

        @Override
        protected void engineUpdate(byte input) {
            state ^= input;
        }

        @Override
        protected void engineUpdate(byte[] input, int offset, int len) {
            for (int i = offset; i < offset + len; i++) {
                engineUpdate(input[i]);
            }
        }

        @Override
        protected byte[] engineDigest() {
            byte[] result = {state};
            engineReset();
            return result;
        }

        @Override
        protected void engineReset() {
            state = 0;
        }
    }

    // 2. The provider: maps (service type, algorithm) to the implementing class
    public static final class StudyProvider extends Provider {
        private static final long serialVersionUID = 1L;

        public StudyProvider() {
            super("Study", "1.0", "Study provider with a toy XOR digest");
            putService(new Service(this, "MessageDigest", "XOR",
                XorDigest.class.getName(), null, null));
        }
    }

    // 3. The application: uses only the standard JCA service class
    static void main() throws Exception {
        Security.addProvider(new StudyProvider());

        MessageDigest md = MessageDigest.getInstance("XOR", "Study");
        byte[] digest = md.digest(new byte[] {0x01, 0x02, 0x04});

        IO.println("Provider : " + md.getProvider().getName());
        IO.println("Algorithm: " + md.getAlgorithm());
        IO.println("Digest   : " + HexFormat.of().formatHex(digest));
    }
}
