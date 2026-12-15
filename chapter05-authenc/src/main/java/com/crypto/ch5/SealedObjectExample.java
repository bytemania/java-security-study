package com.crypto.ch5;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.util.HashMap;
import javax.crypto.Cipher;
import javax.crypto.SealedObject;
import javax.crypto.spec.GCMParameterSpec;

/** Sealing a Serializable object with AES-GCM, sending it, and opening it with a filter in place. */
public class SealedObjectExample {
    record Payment(String to, long cents) implements Serializable { }

    static void main() throws Exception {
        // Only our record and a few basic JDK classes may be deserialized; everything else is rejected
        ObjectInputFilter.Config.setSerialFilter(ObjectInputFilter.Config.createFilter(
                "com.crypto.ch5.*;javax.crypto.SealedObject;java.lang.*;!*"));

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.NONCE));
        SealedObject sealed = new SealedObject(new Payment("alice", 10_000), cipher);
        IO.println("algorithm stored in the object: " + sealed.getAlgorithm());

        byte[] wire = serialize(sealed);                              // e.g. written to a file
        SealedObject received = (SealedObject) deserialize(wire);
        Payment payment = (Payment) received.getObject(Demo.KEY);    // decrypts and deserializes
        IO.println("opened: " + payment);

        // A sealed HashMap is decrypted, but the filter stops its deserialization
        cipher.init(Cipher.ENCRYPT_MODE, Demo.KEY, new GCMParameterSpec(128, Demo.HEX.parseHex("000000000000000000000001")));
        SealedObject other = new SealedObject(new HashMap<String, String>(), cipher);
        try {
            other.getObject(Demo.KEY);
        } catch (Exception e) {
            IO.println("filtered: " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    static byte[] serialize(Object o) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(o);
        }
        return bytes.toByteArray();
    }

    static Object deserialize(byte[] data) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data))) {
            return in.readObject();
        }
    }
}
