# Java Security / Bouncy Castle study

The programs of the book *Java Security* (volume 1 of 3): [notes](https://github.com/bytemania/java-security-notes), with the PDF, EPUB and MOBI on its [releases page](https://github.com/bytemania/java-security-notes/releases). Java 25, Gradle 9 (Kotlin DSL), Bouncy Castle.

The programs are those of the listings, in the style of Java 25: `static void main()` and `IO.println`.

## Layout

    settings.gradle.kts          lists the modules and includes build-logic
    build.gradle.kts             parent only, no source
    gradle/libs.versions.toml    all versions
    build-logic/                 convention plugin `study.java-conventions`
    chapter01-asn1/              Chapter 1: ASN.1
    chapter02-overview/          Chapter 2: Overview
    chapter03-ciphers/           Chapter 3: Block and Stream Ciphers
    chapter04-digests/           Chapter 4: Message Digests, MACs, KDFs and XOFs
    chapter05-authenc/           Chapter 5: Authenticated Modes, Key Wrapping and the SealedObject
    chapter06-pbkdf/             Chapter 6: Password-Based Key Generation and Key Splitting
    chapter07-signatures/        Chapter 7: Digital Signatures
    chapter08-keytransport/      Chapter 8: Key Transport, Key Agreement and Key Exchange
    chapter09-x509/              Chapter 9: X.509 Certificates and Attribute Certificates
    chapter10-keystore/          Chapter 10: Key and Certificate Storage
    chapter11-revocation/        Chapter 11: Certificate Revocation and Certificate Paths
    chapter12-certreq/           Chapter 12: Certification Requests and Certificate Management
    examples/                    custom.security, for PrecedenceAndSelectionDemo (chapter 2)
    appendix/                    Appendix A: installation check (com.crypto.appendix.a), Appendix C: Merkle trees (com.crypto.appendix.c)
    appendix-pqtls/              Appendix D: post-quantum TLS hello with Spring Boot (server/, client/, make-stores.sh; com.crypto.hello)

## Commands

    ./gradlew build                      # compile and test everything
    ./gradlew :chapter01-asn1:run        # run a chapter
    ./gradlew :chapter01-asn1:test       # test one chapter

    ./gradlew installDist && .github/scripts/run-programs.sh   # run every program and script

GitHub builds and tests the project and runs every program on each push to `main` ([ci.yml](.github/workflows/ci.yml)).

## Adding a chapter

1. Create `chapterNN-<topic>/build.gradle.kts`:

       plugins {
           id("study.java-conventions")
       }

       application {
           mainClass = "com.crypto.<topic>.Main"
       }

2. Add `include("chapterNN-<topic>")` to `settings.gradle.kts`.
3. Add sources under `src/main/java` and tests under `src/test/java`.

A JDK 25 must be installed locally; no toolchain download repository is configured.
