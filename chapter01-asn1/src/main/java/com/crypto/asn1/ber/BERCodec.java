package com.crypto.asn1.ber;

import com.crypto.asn1.model.UserProfile;
import org.bouncycastle.asn1.*;

import java.io.IOException;

public final class BERCodec {

    private BERCodec() {}

    public static byte[] toBER(UserProfile profile) throws IOException {
        var metadata = new BERSequence(new ASN1Encodable[] {
                new DERUTF8String(profile.metadata().department()),
                ASN1Boolean.getInstance(profile.metadata().active())
        });
        var sequence = new BERSequence(new ASN1Encodable[] {
                new DERUTF8String(profile.name()),
                new ASN1Integer(profile.age()),
                new DERIA5String(profile.dateOfBirth().toString()),
                metadata
        });
        return sequence.getEncoded(ASN1Encoding.BER);
    }

    public static UserProfile fromBER(byte[] ber) throws IOException {
        try (var in = new ASN1InputStream(ber)) {
            return UserProfile.getInstance(in.readObject());
        }
    }
}
