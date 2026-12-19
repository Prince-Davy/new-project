package com.legacyguard;

import com.legacyguard.ScanModel.AffectedRange;
import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.ReleaseEvidence;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import javax.xml.parsers.DocumentBuilderFactory;

/** Client pom.xml patching: versions changed where they are written, everything else preserved. No network. */
public final class PomPatcherTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    static final String BOOT_POM = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project xmlns="http://maven.apache.org/POM/4.0.0">
                <modelVersion>4.0.0</modelVersion>
                <parent>
                    <groupId>org.springframework.boot</groupId>
                    <artifactId>spring-boot-starter-parent</artifactId>
                    <version>2.5.0</version>
                    <relativePath/> <!-- lookup parent from repository -->
                </parent>
                <groupId>com.example</groupId>
                <artifactId>demo</artifactId>
                <version>1.0.0</version>
                <properties>
                    <java.version>11</java.version>
                    <tomcat.version>9.0.46</tomcat.version>
                </properties>
                <dependencies>
                    <!-- logback, tomcat : gérés par Spring Boot -->
                    <dependency>
                        <groupId>org.springframework.boot</groupId>
                        <artifactId>spring-boot-starter-web</artifactId>
                    </dependency>
                    <dependency>
                        <groupId>com.google.guava</groupId>
                        <artifactId>guava</artifactId>
                        <version>29.0-jre</version>
                    </dependency>
                </dependencies>
                <build>
                    <plugins>
                        <plugin>
                            <groupId>org.example</groupId>
                            <artifactId>plugin</artifactId>
                            <dependencies>
                                <dependency>
                                    <groupId>ch.qos.logback</groupId>
                                    <artifactId>logback-core</artifactId>
                                    <version>1.2.3</version>
                                </dependency>
                            </dependencies>
                        </plugin>
                    </plugins>
                </build>
            </project>
            """;

    private static void wellFormed(String xml) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    private static Vulnerability adv(String id, String component, String version, String fixed) {
        return new Vulnerability(id, component, version, "https://osv.dev/vulnerability/" + id, "s", List.of(), "HIGH", "OSV", "",
                List.of(fixed), "", true, false, List.of(new AffectedRange("0", fixed, "")));
    }

    private static void bootProject() throws Exception {
        var result = PomPatcher.patch(BOOT_POM, OverrideSnippetsTests.sample(), "compatible");
        String patched = (String) result.get("patchedPom");
        wellFormed(patched);
        ok(patched.contains("<version>2.7.18</version>\n        <relativePath/> <!-- lookup parent from repository -->"),
                "parent raised, the comment next to it kept");
        ok(patched.contains("<tomcat.version>9.0.125</tomcat.version>") && !patched.contains("<tomcat.version>9.0.46"),
                "existing Spring Boot property changed in place");
        ok(patched.contains("<logback.version>1.2.13</logback.version>"), "missing Spring Boot property added");
        ok(patched.contains("<artifactId>logback-core</artifactId>\n                        <version>1.2.3</version>"),
                "plugin dependencies are never touched");
        ok(patched.contains("<version>29.0-jre</version>"), "no major upgrade (guava stays)");
        ok(patched.contains("<!-- logback, tomcat : gérés par Spring Boot -->"), "comments preserved");
        int managementAt = patched.indexOf("<dependencyManagement>"), dependenciesAt = patched.indexOf("<dependencies>\n        <!-- logback");
        ok(managementAt > 0 && managementAt < dependenciesAt && patched.contains("<artifactId>tomcat-embed-el</artifactId>"),
                "artifacts without a usable property go into a new dependencyManagement section");
        String diff = (String) result.get("diff");
        ok(diff.contains("-        <version>2.5.0</version>\n+        <version>2.7.18</version>"), "unified diff, removal before addition:\n" + diff);
        ok(diff.lines().filter(l -> l.startsWith("-") && !l.startsWith("---")).count() == 2, "only two lines removed (parent, tomcat):\n" + diff);
        ok(((List<?>) result.get("notes")).stream().anyMatch(n -> n.toString().contains("Java 11")), "Java 11 note");
        ok("11".equals(result.get("javaVersion")), "Java version read from the pom");
        @SuppressWarnings("unchecked") var changes = (List<Map<String,Object>>) result.get("changes");
        ok(changes.stream().anyMatch(c -> "PARENT".equals(c.get("how"))) && changes.stream().anyMatch(c -> "BOOT_PROPERTY".equals(c.get("how"))),
                "changes say how each version was moved: " + changes);
    }

    private static void plainProject() throws Exception {
        String pom = """
                <project>
                  <modelVersion>4.0.0</modelVersion>
                  <groupId>com.example</groupId><artifactId>batch</artifactId><version>1</version>
                  <properties>
                    <commons-io.version>2.6</commons-io.version>
                  </properties>
                  <dependencyManagement>
                    <dependencies>
                      <dependency>
                        <groupId>com.fasterxml.jackson.core</groupId>
                        <artifactId>jackson-databind</artifactId>
                        <version>2.12.3</version>
                      </dependency>
                    </dependencies>
                  </dependencyManagement>
                  <dependencies>
                    <dependency>
                      <groupId>commons-io</groupId>
                      <artifactId>commons-io</artifactId>
                      <version>${commons-io.version}</version>
                    </dependency>
                    <dependency>
                      <groupId>org.apache.commons</groupId>
                      <artifactId>commons-text</artifactId>
                      <version>1.9</version>
                    </dependency>
                    <dependency>
                      <groupId>org.example</groupId>
                      <artifactId>pinned</artifactId>
                      <version>5.0</version>
                    </dependency>
                  </dependencies>
                </project>
                """;
        var components = List.of(new Component("commons-io", "commons-io", "2.6", "", "library"),
                new Component("commons-text", "org.apache.commons", "1.9", "", "library"),
                new Component("jackson-databind", "com.fasterxml.jackson.core", "2.12.3", "", "library"),
                new Component("pinned", "org.example", "4.0", "", "library"));
        var vulns = List.of(adv("GHSA-io", "commons-io:commons-io", "2.6", "2.14.0"),
                adv("GHSA-tx", "org.apache.commons:commons-text", "1.9", "1.10.0"),
                adv("GHSA-jd", "com.fasterxml.jackson.core:jackson-databind", "2.12.3", "2.12.7"),
                adv("GHSA-pn", "org.example:pinned", "4.0", "4.1"));
        var releases = new ReleaseEvidence(true, "2026-12-19T00:00:00Z", Map.of(
                "commons-io:commons-io", List.of("2.6", "2.14.0"), "org.apache.commons:commons-text", List.of("1.9", "1.10.0"),
                "com.fasterxml.jackson.core:jackson-databind", List.of("2.12.3", "2.12.7"), "org.example:pinned", List.of("4.0", "4.1")));
        var scan = new Scan("88888888-8888-4888-8888-888888888888", "batch", "2026-12-19T00:00:00Z", "CHECKED", 20, "", "",
                components, vulns, List.of(), List.of(), DependencyGraph.Data.empty(), ScanModel.OsvCoverage.unavailable(),
                ScanModel.OsvDiagnostics.unavailable(), ScanModel.KevEvidence.unavailable(), ScanModel.EpssEvidence.unavailable(),
                releases, ScanModel.BootEvidence.unavailable());
        var result = PomPatcher.patch(pom, scan, "compatible");
        String patched = (String) result.get("patchedPom");
        wellFormed(patched);
        ok(patched.contains("<commons-io.version>2.14.0</commons-io.version>") && patched.contains("<version>${commons-io.version}</version>"),
                "version through a project property: the property is changed, the reference kept");
        ok(patched.contains("<artifactId>commons-text</artifactId>\n      <version>1.10.0</version>"), "literal version changed in place");
        ok(patched.contains("<artifactId>jackson-databind</artifactId>\n        <version>2.12.7</version>"), "existing dependencyManagement entry changed");
        ok(patched.contains("<artifactId>pinned</artifactId>\n      <version>5.0</version>"), "never downgrade a version already above the target");
        ok(patched.indexOf("<dependencyManagement>") == patched.lastIndexOf("<dependencyManagement>"), "no duplicate dependencyManagement");
    }

    public static void main(String[] args) throws Exception {
        bootProject();
        plainProject();
        for (String bad : List.of("<!DOCTYPE project [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><project>&x;</project>",
                "<settings></settings>", "<project><dependencies></project>", ""))
            try {
                PomPatcher.patch(bad, OverrideSnippetsTests.sample(), "compatible");
                throw new AssertionError("must be refused: " + bad);
            } catch (IllegalArgumentException expected) { /* refused */ }
        ok(UnifiedDiff.of("f", "a\nb\nc\n", "a\nb\nc\n").isEmpty(), "no diff for identical files");
        System.out.println("PASS: pom.xml patched in place (parent, properties, declared and managed versions), plugins untouched, no downgrade, DOCTYPE refused, diff");
    }
}
