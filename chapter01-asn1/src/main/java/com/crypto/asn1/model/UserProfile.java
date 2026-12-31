package com.crypto.asn1.model;

import org.bouncycastle.asn1.*;

import java.time.LocalDate;
import java.util.Objects;

public record UserProfile(String name, int age, LocalDate dateOfBirth,
                          UserProfileMetadata metadata)
        implements ASN1Encodable {

    public UserProfile {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(dateOfBirth, "dateOfBirth");
        Objects.requireNonNull(metadata, "metadata");
        if (age < 0 || age > 150) {
            throw new IllegalArgumentException("age out of range: " + age);
        }
    }

    public static UserProfile getInstance(Object obj) {
        return switch (obj) {
            case null -> null;
            case UserProfile profile -> profile;
            default -> {
                var seq = ASN1Sequence.getInstance(obj);
                yield new UserProfile(
                        DERUTF8String.getInstance(seq.getObjectAt(0)).getString(),
                        ASN1Integer.getInstance(seq.getObjectAt(1)).intValueExact(),
                        LocalDate.parse(DERIA5String.getInstance(
                                seq.getObjectAt(2)).getString()),
                        UserProfileMetadata.getInstance(seq.getObjectAt(3)));
            }
        };
    }

    @Override
    public ASN1Primitive toASN1Primitive() {
        return new DERSequence(new ASN1Encodable[] {
                new DERUTF8String(name),
                new ASN1Integer(age),
                new DERIA5String(dateOfBirth.toString()), // ISO format: YYYY-MM-DD
                metadata.toASN1Primitive()                // Nested sequence
        });
    }
}
