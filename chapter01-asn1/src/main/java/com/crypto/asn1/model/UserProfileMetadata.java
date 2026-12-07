package com.crypto.asn1.model;

import org.bouncycastle.asn1.*;

import java.util.Objects;

public record UserProfileMetadata(String department, boolean active)
        implements ASN1Encodable {

    public UserProfileMetadata {
        Objects.requireNonNull(department, "department");
    }

    public static UserProfileMetadata getInstance(Object obj) {
        return switch (obj) {
            case null -> null;
            case UserProfileMetadata metadata -> metadata;
            default -> {
                var seq = ASN1Sequence.getInstance(obj);
                yield new UserProfileMetadata(
                        DERUTF8String.getInstance(seq.getObjectAt(0)).getString(),
                        ASN1Boolean.getInstance(seq.getObjectAt(1)).isTrue());
            }
        };
    }

    @Override
    public ASN1Primitive toASN1Primitive() {
        return new DERSequence(new ASN1Encodable[] {
                new DERUTF8String(department),
                ASN1Boolean.getInstance(active)
        });
    }
}
