package com.crypto.appendix.c;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/** A Merkle tree as in RFC 6962: root, inclusion proofs and tamper detection. */
public class MerkleTree {
    /** One step of a proof: the sibling hash and which side it is on. */
    record Step(byte[] hash, boolean siblingIsLeft) { }

    static void main() throws Exception {
        List<byte[]> items = new ArrayList<>();
        for (String s : new String[] {"alpha", "bravo", "charlie", "delta", "echo"}) {
            items.add(s.getBytes(StandardCharsets.UTF_8));
        }
        HexFormat hex = HexFormat.of();

        byte[] root = root(items, 0, items.size());
        IO.println("root of 5 items: " + hex.formatHex(root));

        int index = 2;                                  // prove that "charlie" is in the tree
        List<Step> proof = new ArrayList<>();
        prove(items, 0, items.size(), index, proof);
        IO.println("proof for \"charlie\" has " + proof.size() + " hashes");
        IO.println("genuine item accepted : " + verify(items.get(index), proof, root));
        IO.println("modified item accepted: "
                + verify("charlie!".getBytes(StandardCharsets.UTF_8), proof, root));

        // Changing one item changes the root
        items.set(4, "ECHO".getBytes(StandardCharsets.UTF_8));
        IO.println("root after changing one item: " + hex.formatHex(root(items, 0, items.size())));
    }

    static byte[] hashLeaf(byte[] data) throws Exception {
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        h.update((byte) 0x00);                         // prefix: this is a leaf
        return h.digest(data);
    }

    static byte[] hashNode(byte[] left, byte[] right) throws Exception {
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        h.update((byte) 0x01);                         // prefix: this is an inner node
        h.update(left);
        return h.digest(right);
    }

    /** Hash of items[from, to): split at the largest power of two below the size. */
    static byte[] root(List<byte[]> items, int from, int to) throws Exception {
        if (to - from == 1) {
            return hashLeaf(items.get(from));
        }
        int split = from + Integer.highestOneBit(to - from - 1);
        return hashNode(root(items, from, split), root(items, split, to));
    }

    /** Collect the sibling hashes from the item up to the root, nearest first. */
    static void prove(List<byte[]> items, int from, int to, int index, List<Step> proof) throws Exception {
        if (to - from == 1) {
            return;
        }
        int split = from + Integer.highestOneBit(to - from - 1);
        if (index < split) {
            prove(items, from, split, index, proof);
            proof.add(new Step(root(items, split, to), false));
        } else {
            prove(items, split, to, index, proof);
            proof.add(new Step(root(items, from, split), true));
        }
    }

    static boolean verify(byte[] item, List<Step> proof, byte[] expectedRoot) throws Exception {
        byte[] hash = hashLeaf(item);
        for (Step step : proof) {
            hash = step.siblingIsLeft() ? hashNode(step.hash(), hash) : hashNode(hash, step.hash());
        }
        return MessageDigest.isEqual(hash, expectedRoot);
    }
}
