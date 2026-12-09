plugins {
    id("study.java-conventions")
}

application {
    mainClass = "com.crypto.ch3.KeyDemo"
}

// ./gradlew :chapter03-ciphers:encryptImage writes the pictures to build/images.
tasks.register<JavaExec>("encryptImage") {
    group = "application"
    description = "Encrypts the picture in src/main/resources/images (lenna.png) with each mode."
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass = "com.crypto.ch3.ImageEncryptionRunner"
}
