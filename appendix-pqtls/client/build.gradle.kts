import org.springframework.boot.gradle.plugin.SpringBootPlugin

plugins {
    id("study.java-conventions")
    id("org.springframework.boot")
}

dependencies {
    implementation(platform(SpringBootPlugin.BOM_COORDINATES))
    implementation("org.springframework.boot:spring-boot-starter-restclient")
    implementation("org.bouncycastle:bctls-jdk18on:${libs.versions.bouncycastle.get()}")   // only for ML-DSA
}
