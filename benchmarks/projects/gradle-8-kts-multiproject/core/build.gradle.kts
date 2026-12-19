plugins {
    `java-library`
    alias(libs.plugins.spring.boot)
    alias(libs.plugins.dependency.management)
}

java { sourceCompatibility = JavaVersion.VERSION_17 }

tasks.named("bootJar") { enabled = false }

dependencies {
    // commons-text vient du catalogue
    implementation(libs.commons.text)
    implementation(libs.guava)
    implementation("org.yaml:snakeyaml")
    implementation("com.fasterxml.jackson.core:jackson-databind")
    implementation("commons-io:commons-io:2.6")
    implementation("org.apache.commons:commons-compress:${property("compressVersion")}")
}
