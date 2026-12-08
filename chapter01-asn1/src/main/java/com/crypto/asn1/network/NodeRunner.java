package com.crypto.asn1.network;

import com.crypto.asn1.ber.BERCodec;
import com.crypto.asn1.model.UserProfile;
import com.crypto.asn1.model.UserProfileMetadata;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1InputStream;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.LocalDate;
import java.util.HexFormat;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public class NodeRunner {
    private static final int PORT = 19850;
    private static final int MAX_FRAME_BYTES = 1 << 20;
    private static final HexFormat HEX = HexFormat.ofDelimiter(" ").withUpperCase();
    private static final CountDownLatch serverReady = new CountDownLatch(1);

    // Java 25 (JEP 512): no String[] required; public because Main calls it from another package
    public static void main() throws Exception {
        // Start Receiver Node (Server) on a virtual thread
        var receiver = Thread.ofVirtual()
                .name("receiver-node")
                .start(NodeRunner::runReceiverNode);

        // Wait for server socket initialization
        if (!serverReady.await(5, TimeUnit.SECONDS)) {
            throw new IllegalStateException("Receiver node did not start in time");
        }

        // Start Sender Node (Client)
        runSenderNode();

        receiver.join();
    }

    private static void runReceiverNode() {
        try (var serverSocket = new ServerSocket(PORT)) {
            serverReady.countDown();
            IO.println("[Receiver Node] Listening on port " + PORT + "...");

            try (var socket = serverSocket.accept();
                 var in = new DataInputStream(socket.getInputStream())) {

                IO.println("[Receiver Node] Client connected.");

                // 1. Receive & Deserialize DER Format
                var derBytes = readFrame(in);
                IO.println("\n--- [Receiver Node] Received DER Packet ---");
                IO.println(HEX.formatHex(derBytes));
                try (var asn1In = new ASN1InputStream(derBytes)) {
                    var derProfile = UserProfile.getInstance(asn1In.readObject());
                    IO.println(describe(derProfile));
                }

                // 2. Receive & Deserialize BER Format (indefinite length)
                var berBytes = readFrame(in);
                IO.println("\n--- [Receiver Node] Received BER Packet ---");
                IO.println(HEX.formatHex(berBytes));
                var berProfile = BERCodec.fromBER(berBytes);
                IO.println(describe(berProfile));
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static void runSenderNode() {
        try (var socket = new Socket("localhost", PORT);
             var out = new DataOutputStream(socket.getOutputStream())) {

            IO.println("[Sender Node] Connected to Receiver Server.");

            // Construct Protocol Payload
            var profile = new UserProfile(
                    "Alice Smith", 34, LocalDate.of(1992, 5, 14),
                    new UserProfileMetadata("Cyber Security Architecture", true));

            // 1. Serialize & Send DER Payload
            var derBytes = profile.toASN1Primitive().getEncoded(ASN1Encoding.DER);
            writeFrame(out, derBytes);
            IO.println("[Sender Node] Transmitted DER packet (" + derBytes.length + " bytes).");
            IO.println(HEX.formatHex(derBytes));

            // 2. Serialize & Send BER Payload (indefinite length)
            var berBytes = BERCodec.toBER(profile);
            writeFrame(out, berBytes);
            IO.println("[Sender Node] Transmitted BER packet (" + berBytes.length + " bytes).");
            IO.println(HEX.formatHex(berBytes));

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static String describe(UserProfile profile) {
        return """
                Name: %s
                Age: %d
                DOB: %s
                Department: %s
                Active: %b""".formatted(
                profile.name(), profile.age(), profile.dateOfBirth(),
                profile.metadata().department(), profile.metadata().active());
    }

    private static byte[] readFrame(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length < 0 || length > MAX_FRAME_BYTES) {
            throw new IOException("Invalid frame length: " + length);
        }
        var buffer = new byte[length];
        in.readFully(buffer);
        return buffer;
    }

    private static void writeFrame(DataOutputStream out, byte[] data) throws IOException {
        out.writeInt(data.length);
        out.write(data);
        out.flush();
    }
}
