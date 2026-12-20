pluginManagement {
    // Makes the plugins defined in build-logic/ available to every module.
    includeBuild("build-logic")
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
