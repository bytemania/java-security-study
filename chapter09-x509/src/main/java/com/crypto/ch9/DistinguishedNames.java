package com.crypto.ch9;

import java.util.Arrays;
import java.util.HexFormat;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;

/** A distinguished name in its string forms, its encoding, and how names compare. */
class DistinguishedNames {
    static void main() throws Exception {
        // Bouncy Castle: build the name in encoding order, from the root down
        X500Name bcName = new X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.C, "PT")
            .addRDN(BCStyle.O, "Crypto Notes")
            .addRDN(BCStyle.OU, "Engineering")
            .addRDN(BCStyle.CN, "Alice Silva")
            .build();
        byte[] der = bcName.getEncoded();

        // the JDK reads the same DER and prints it in RFC 4514 order
        X500Principal jdkName = new X500Principal(der);
        IO.println("BC string   : " + bcName);
        IO.println("RFC 2253    : "
            + jdkName.getName(X500Principal.RFC2253));
        IO.println("canonical   : "
            + jdkName.getName(X500Principal.CANONICAL));
        IO.println("DER length  : " + der.length + " bytes");
        IO.println("DER start   : "
            + HexFormat.of().formatHex(der, 0, 15) + "...");

        // a name typed differently: other case, extra spaces, UTF8String values
        X500Principal typed = new X500Principal(
            "cn=alice  silva, ou=ENGINEERING, o=crypto notes, c=pt");
        IO.println("same DER    : "
            + Arrays.equals(der, typed.getEncoded()));
        IO.println("JDK equals  : " + jdkName.equals(typed));
        IO.println("BC equals   : "
            + bcName.equals(X500Name.getInstance(typed.getEncoded())));

        // the order of the RDNs is part of the name
        X500Name reversed = new X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.CN, "Alice Silva")
            .addRDN(BCStyle.OU, "Engineering")
            .addRDN(BCStyle.O, "Crypto Notes")
            .addRDN(BCStyle.C, "PT")
            .build();
        X500Principal jdkReversed = new X500Principal(reversed.getEncoded());
        IO.println("reversed JDK: " + jdkName.equals(jdkReversed));
        IO.println("reversed BC : " + bcName.equals(reversed));

        // a multi-valued RDN: two attributes in one set
        X500Principal multi =
            new X500Principal("CN=Alice Silva+UID=asilva, O=Crypto Notes");
        IO.println("multi-valued: " + multi.getName(X500Principal.RFC2253)
            + " (" + X500Name.getInstance(multi.getEncoded()).getRDNs().length
            + " RDNs)");
    }
}
