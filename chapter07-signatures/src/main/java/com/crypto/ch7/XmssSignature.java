package com.crypto.ch7;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.interfaces.XMSSMTPrivateKey;
import org.bouncycastle.jcajce.interfaces.XMSSPrivateKey;
import org.bouncycastle.jcajce.spec.XMSSMTParameterSpec;
import org.bouncycastle.jcajce.spec.XMSSParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** XMSS and XMSS^MT from Bouncy Castle: sizes, key generation time and state. */
class XmssSignature {
    static final byte[] MSG = "firmware 1.0".getBytes(StandardCharsets.UTF_8);

    static KeyPair show(String alg, AlgorithmParameterSpec spec, String name)
            throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(alg, "BC");
        generator.initialize(spec);
        long start = System.nanoTime();
        KeyPair pair = generator.generateKeyPair();
        long ms = (System.nanoTime() - start) / 1_000_000;

        Signature signer = Signature.getInstance(alg, "BC");
        signer.initSign(pair.getPrivate());
        signer.update(MSG);
        byte[] sig = signer.sign();
        signer.initVerify(pair.getPublic());
        signer.update(MSG);
        int pub = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded())
            .getPublicKeyData().getOctets().length;
        long left = pair.getPrivate() instanceof XMSSPrivateKey k
            ? k.getUsagesRemaining() : ((XMSSMTPrivateKey) pair.getPrivate())
                .getUsagesRemaining();
        IO.println("%-20s keys %6d ms, pub %d, sig %d, valid %b, left %d".formatted(
            name, ms, pub, sig.length, signer.verify(sig), left));
        return pair;
    }

    static void main() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair small = show("XMSS", XMSSParameterSpec.SHA2_10_256,
            "XMSS-SHA2_10_256");
        show("XMSS", XMSSParameterSpec.SHA2_16_256, "XMSS-SHA2_16_256");
        show("XMSSMT", XMSSMTParameterSpec.XMSSMT_SHA2_20d2_256,
            "XMSSMT-SHA2_20/2_256");
        show("XMSSMT", XMSSMTParameterSpec.XMSSMT_SHA2_20d4_256,
            "XMSSMT-SHA2_20/4_256");

        // The index is the first field of the signature; a shard takes a range
        XMSSPrivateKey key = (XMSSPrivateKey) small.getPrivate();
        Signature signer = Signature.getInstance("XMSS", "BC");
        signer.initSign(key);
        signer.update(MSG);
        int index = ByteBuffer.wrap(signer.sign()).getInt();
        XMSSPrivateKey shard = key.extractKeyShard(100);
        IO.println("Second signature uses index " + index
            + "; shard of 100 starts at " + shard.getIndex());
        IO.println("The key now starts at " + key.getIndex() + " with "
            + key.getUsagesRemaining() + " left");
    }
}
