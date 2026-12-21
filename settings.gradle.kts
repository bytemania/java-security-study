pluginManagement {
    // Makes the plugins defined in build-logic/ available to every module.
    includeBuild("build-logic")
    plugins {
        // Spring Boot plugin, for the Spring Boot TLS tutorial (appendix-pqtls).
        id("org.springframework.boot") version "4.2.1"
    }
}

dependencyResolutionManagement {
    // Repositories are declared here only; a module declaring its own fails the build.
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        mavenCentral()
    }
}

rootProject.name = "java-security-study"

// One module per book chapter.
include("chapter01-asn1")
include("chapter02-overview")
include("chapter03-ciphers")
include("chapter04-digests")
include("appendix")
include("chapter05-authenc")
include("chapter06-pbkdf")
include("chapter07-signatures")
include("chapter08-keytransport")
include("chapter09-x509")
include("chapter10-keystore")
include("appendix-pqtls:server", "appendix-pqtls:client")
include("chapter11-revocation")
include("chapter12-certreq")
