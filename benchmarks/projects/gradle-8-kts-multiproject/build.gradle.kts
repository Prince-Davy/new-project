plugins {
    alias(libs.plugins.spring.boot) apply false
    alias(libs.plugins.dependency.management) apply false
    id("org.cyclonedx.bom") version "1.8.2"
}

allprojects {
    group = "com.acme.shop"
    version = "1.0.0"
    repositories { mavenCentral() }
}

tasks.cyclonedxBom {
    setIncludeConfigs(listOf("runtimeClasspath"))
    setOutputFormat("json")
    setOutputName("bom")
}
