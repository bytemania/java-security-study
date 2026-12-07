// build-logic is a separate "included build", so it needs its own settings.
dependencyResolutionManagement {
    repositories {
        gradlePluginPortal()
    }
    // Reuse the main build's version catalog.
    versionCatalogs {
        create("libs") {
            from(files("../gradle/libs.versions.toml"))
        }
    }
}

rootProject.name = "build-logic"
