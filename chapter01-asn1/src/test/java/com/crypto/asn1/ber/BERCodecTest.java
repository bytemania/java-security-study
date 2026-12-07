package com.crypto.asn1.ber;

import com.crypto.asn1.model.UserProfile;
import com.crypto.asn1.model.UserProfileMetadata;
import org.bouncycastle.asn1.ASN1Encoding;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.assertEquals;

class BERCodecTest {

    private final UserProfile profile = new UserProfile(
            "Alice Smith", 34, LocalDate.of(1992, 5, 14),
            new UserProfileMetadata("Cyber Security Architecture", true));

    @Test
    void derRoundTrip() throws IOException {
        byte[] der = profile.toASN1Primitive().getEncoded(ASN1Encoding.DER);

        assertEquals(profile, BERCodec.fromBER(der));
    }

    @Test
    void berRoundTripUsesIndefiniteLength() throws IOException {
        byte[] ber = BERCodec.toBER(profile);

        assertEquals((byte) 0x80, ber[1]);
        assertEquals(profile, BERCodec.fromBER(ber));
    }
}
