plugins {
    java
    alias(libs.plugins.spring.boot)
    alias(libs.plugins.dependency.management)
}

java { sourceCompatibility = JavaVersion.VERSION_17 }

// Tomcat figé pour ce module (ticket OPS-77)
extra["tomcat.version"] = "10.1.1"

dependencies {
    implementation(project(":core"))
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-security")
}
