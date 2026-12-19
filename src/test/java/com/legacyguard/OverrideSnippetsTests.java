package com.legacyguard;

import com.legacyguard.ScanModel.AffectedRange;
import com.legacyguard.ScanModel.BootEvidence;
import com.legacyguard.ScanModel.BootOption;
import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.ReleaseEvidence;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import javax.xml.parsers.DocumentBuilderFactory;

/** Copy-ready overrides: compatible and extended blocks, guard rails, Maven/Gradle text. No network. */
public final class OverrideSnippetsTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static AffectedRange r(String introduced, String fixed) { return new AffectedRange(introduced, fixed, ""); }

    private static Vulnerability adv(String id, String component, String version, AffectedRange... ranges) {
        return new Vulnerability(id, component, version, "https://osv.dev/vulnerability/" + id, "s", List.of(), "HIGH",
                "OSV", "", List.of(), "", true, false, List.of(ranges));
    }

    static Scan sample() {
        String tomcat = "org.apache.tomcat.embed:tomcat-embed-core", el = "org.apache.tomcat.embed:tomcat-embed-el";
        String logback = "ch.qos.logback:logback-core", boot = "org.springframework.boot:spring-boot";
        String guava = "com.google.guava:guava", jackson = "com.fasterxml.jackson.core:jackson-databind";
        var vulns = List.of(
                adv("GHSA-t1", tomcat, "9.0.46", r("0", "9.0.80")),
                adv("GHSA-l1", logback, "1.2.3", r("0", "1.2.13")),
                adv("GHSA-l2", logback, "1.2.3", r("0", "1.5.19")),
                adv("GHSA-b1", boot, "2.5.0", r("0", "2.5.15")),
                adv("GHSA-g1", guava, "29.0-jre", r("0", "32.0.0-android")),
                adv("GHSA-j1", jackson, "2.12.3", r("0", "2.15.0")));
        var components = List.of(
                new Component("tomcat-embed-core", "org.apache.tomcat.embed", "9.0.46", "", "library"),
                new Component("tomcat-embed-el", "org.apache.tomcat.embed", "9.0.46", "", "library"),
                new Component("logback-core", "ch.qos.logback", "1.2.3", "", "library"),
                new Component("spring-boot", "org.springframework.boot", "2.5.0", "", "library"),
                new Component("guava", "com.google.guava", "29.0-jre", "", "library"),
                new Component("jackson-databind", "com.fasterxml.jackson.core", "2.12.3", "", "library"));
        var releases = new ReleaseEvidence(true, "2026-12-19T00:00:00Z", Map.of(
                tomcat, List.of("9.0.46", "9.0.80", "9.0.83", "9.0.125", "10.1.0"),
                el, List.of("9.0.46", "9.0.125", "10.1.0"),
                logback, List.of("1.2.3", "1.2.12", "1.2.13", "1.3.0", "1.5.19"),
                boot, List.of("2.5.0", "2.5.15", "2.7.18", "3.0.0"),
                guava, List.of("29.0-jre", "30.1-jre", "32.0.0-jre"),
                jackson, List.of("2.12.3", "2.13.5", "2.15.0", "2.18.0")));
        var bootEvidence = new BootEvidence(true, "2026-12-19T00:00:00Z", "2.5.0", List.of(
                new BootOption("2.5.15", Map.of(tomcat, "9.0.75", logback, "1.2.11", boot, "2.5.15", jackson, "2.12.7"),
                        Map.of(tomcat, "tomcat.version", logback, "logback.version", jackson, "jackson-bom.version")),
                new BootOption("2.7.18", Map.of(tomcat, "9.0.83", logback, "1.2.12", boot, "2.7.18", jackson, "2.13.5"),
                        Map.of(tomcat, "tomcat.version", logback, "logback.version", jackson, "jackson-bom.version"))),
                Map.of("jackson-bom.version", List.of("2.13.5", "2.15.0")));
        return new Scan("55555555-5555-4555-8555-555555555555", "overrides", "2026-12-19T00:00:00Z", "CHECKED", 40,
                "2.5.0", "", components, vulns, List.of(), List.of(), DependencyGraph.Data.empty(),
                ScanModel.OsvCoverage.unavailable(), ScanModel.OsvDiagnostics.unavailable(), ScanModel.KevEvidence.unavailable(),
                ScanModel.EpssEvidence.unavailable(), releases, bootEvidence);
    }

    @SuppressWarnings("unchecked")
    private static Map<String,String> targets(Map<String,Object> block) {
        Map<String,String> out = new java.util.TreeMap<>();
        for (var e : (List<Map<String,Object>>) block.get("entries")) out.put((String) e.get("coordinate"), (String) e.get("to"));
        return out;
    }

    private static void wellFormed(String xml) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.newDocumentBuilder().parse(new ByteArrayInputStream(("<project>" + xml + "</project>").getBytes(StandardCharsets.UTF_8)));
    }

    public static void main(String[] args) throws Exception {
        var out = OverrideSnippets.forScan(sample());
        ok(Boolean.TRUE.equals(out.get("available")) && "2.7.18".equals(out.get("springBootParent")), "parent raised within major: " + out.get("springBootParent"));
        @SuppressWarnings("unchecked") var compatible = (Map<String,Object>) out.get("compatible");
        @SuppressWarnings("unchecked") var extended = (Map<String,Object>) out.get("extended");
        var c = targets(compatible);
        ok("9.0.125".equals(c.get("org.apache.tomcat.embed:tomcat-embed-core")), "tomcat: latest patch of its line: " + c);
        ok("9.0.125".equals(c.get("org.apache.tomcat.embed:tomcat-embed-el")), "family sibling moves with tomcat-embed-core: " + c);
        ok("1.2.13".equals(c.get("ch.qos.logback:logback-core")), "logback stays below the 1.3 breaking line: " + c);
        ok(!c.containsKey("org.springframework.boot:spring-boot"), "Spring Boot modules are never overridden");
        ok(!c.containsKey("com.google.guava:guava"), "no major upgrade in the block");
        ok(!c.containsKey("com.fasterxml.jackson.core:jackson-databind"), "compatible block keeps the 2.13 line managed by Boot 2.7.18");
        var e = targets(extended);
        ok("2.15.0".equals(e.get("com.fasterxml.jackson.core:jackson-databind")), "extended block crosses the Boot line, not the major: " + e);
        ok("1.2.13".equals(e.get("ch.qos.logback:logback-core")), "breaking line kept in the extended block too");
        ok(!e.containsKey("com.google.guava:guava") && !e.containsKey("org.springframework.boot:spring-boot"), "extended guard rails");

        String maven = (String) compatible.get("maven");
        ok(maven.contains("<artifactId>spring-boot-starter-parent</artifactId>\n  <version>2.7.18</version>"), "parent snippet");
        ok(maven.contains("<artifactId>tomcat-embed-core</artifactId>\n      <version>9.0.125</version>"), "dependencyManagement entry");
        wellFormed(maven);
        wellFormed((String) extended.get("maven"));
        String props = (String) compatible.get("mavenProperties");
        ok(props.contains("<tomcat.version>9.0.125</tomcat.version>") && props.contains("<logback.version>1.2.13</logback.version>"),
                "Spring Boot properties: " + props);
        ok(((String) extended.get("mavenProperties")).contains("<jackson-bom.version>2.15.0</jackson-bom.version>"),
                "imported BOM property only with a published BOM version");
        wellFormed(props);
        String gradle = (String) compatible.get("gradle");
        ok(gradle.contains("dependency 'org.apache.tomcat.embed:tomcat-embed-core:9.0.125'")
                && gradle.contains("implementation('ch.qos.logback:logback-core:1.2.13')"), "Gradle blocks");
        ok(((String) compatible.get("gradleProperties")).contains("ext['tomcat.version'] = '9.0.125'"), "Gradle properties");

        // Known advisories after the compatible block: logback GHSA-l2 (needs 1.5.19), guava, jackson. Boot module cleared by 2.7.18.
        ok(((Number) compatible.get("predictedAdvisoriesAfter")).intValue() == 3, "prediction: " + compatible.get("predictedAdvisoriesAfter"));
        ok(((Number) extended.get("predictedAdvisoriesAfter")).intValue() == 2, "extended prediction: " + extended.get("predictedAdvisoriesAfter"));
        @SuppressWarnings("unchecked") var beyond = (List<Map<String,Object>>) compatible.get("beyondThisBlock");
        ok(beyond.stream().anyMatch(b -> Json.string(b.get("note")).contains("SLF4J 2")), "logback limit explained");
        ok(beyond.stream().anyMatch(b -> Json.string(b.get("note")).contains("parent vers 2.7.18")), "Boot modules covered by the parent");
        ok(HtmlReport.render(sample()).contains("Correctifs prêts à copier"), "HTML report section");
        ok(!Boolean.TRUE.equals(OverrideSnippets.forScan(new Scan("66666666-6666-4666-8666-666666666666", "x",
                "2026-12-19T00:00:00Z", "NOT_CHECKED", null, "", "", List.of(), List.of(), List.of(), List.of())).get("available")),
                "no block without a checked scan");
        System.out.println("PASS: compatible/extended blocks, Boot parent, no major, breaking lines, siblings, properties, Maven XML, Gradle, prediction");
    }
}
