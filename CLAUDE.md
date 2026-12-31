# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

The programs of the book *Java Security* (LaTeX notes in `../tex/java_security`, public as `bytemania/java-security-notes`; 12 chapters and four appendices). The book and this repo hold the same programs: change both together, and run the program again for the output printed in the book.

Only the style may differ from a listing: `static void main()`, `IO.println("...".formatted(...))` for `printf`, imports, and the package of the appendix programs.

## Commands

```bash
./gradlew build                          # compile and test all modules
./gradlew :chapter01-asn1:run            # run a chapter's Main
./gradlew :chapter01-asn1:test           # test one chapter
./gradlew :chapter01-asn1:test --tests 'com.crypto.asn1.MainTest.bouncyCastleProviderLoads'
```

There is no separate lint task; `javac` runs with `-Xlint:all`.

## Architecture

- The root project is a parent only: no source and no plugins.
- `build-logic/` is an included build providing the convention plugin `study.java-conventions` (`java` + `application`, toolchain, Bouncy Castle, JUnit 5, test logging). Shared configuration goes there; a module's `build.gradle.kts` only applies the plugin and sets `application.mainClass`.
- `gradle/libs.versions.toml` holds all versions, including the Java version. `build-logic` imports the same file, and the convention plugin reads it through `VersionCatalogsExtension` (`libs.findLibrary(...)`) because type-safe accessors are unavailable in precompiled script plugins.
- Repositories are declared only in `settings.gradle.kts` (`FAIL_ON_PROJECT_REPOS`).
- JUnit is deliberately on the 5.x line.
- The configuration cache is enabled, so build logic must be compatible with it.
- A local JDK 25 is required; no toolchain download repository is configured.

## CI

`.github/workflows/ci.yml` runs on pushes to `main`/`master` only, on macOS runners, like the CI of the network programs (volume 2): `./gradlew build`, then every class with a `static void main` and every shell script through `.github/scripts/run-programs.sh` (about six minutes; run `./gradlew installDist` first to use it locally). A program that needs arguments or files must get them there, or go on its `SKIP` list with the reason.

## Chapter modules

Each book chapter is one module named `chapterNN-<topic>` with the package of the book's listings: `com.crypto.asn1` for chapter 1, `com.crypto.ch1` for chapter 2, and `com.crypto.ch<N>` from chapter 3 on. Add it with `include(...)` in `settings.gradle.kts` and list it in `README.md`.

Only chapter 1 has a `Main` class (it registers `BouncyCastleProvider` and prints its name and version) and JUnit tests. The other modules are checked by running every program (see CI).

## Java style

Use Java 25 patterns, also when the code comes from a book listing that is written in an older style.

- Declare the entry point as `static void main()`: no `public` and no `String[] args` unless the arguments are used.
- Print with `IO.println`, not `System.out.println`.

```java
public class ExampleDemo {
    static void main() {
        IO.println("Hello");
    }
}
```
