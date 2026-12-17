package com.legacyguard;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipInputStream;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * V1.0: bounded, read-only review of a V0.9 public PetClinic evidence bundle.
 * This does NOT execute builds, attest GitHub identity or authorize customer code.
 */
public final class EvidenceBundleReview {
    private static final String SOURCE = "spring-projects/spring-petclinic";
    private static final String SOURCE_SHA = "9a5d50cf5343558e12b528f7299af8698fb753fc";
    private static final String PACKAGE = "org.webjars.npm:bootstrap";
    private static final String BEFORE = "5.3.8";
    private static final String AFTER = "5.3.9";
    private static final int MAX_ZIP_BYTES = 2 * 1024 * 1024;
    private static final int MAX_FILE_BYTES = 2 * 1024 * 1024;
    private static final int MAX_TOTAL_BYTES = 8 * 1024 * 1024;
    private static final int MAX_FILES = 33;
    private static final String[] REQUIRED = {
            "artifacts/remediation-validation.json", "artifacts/sandbox-validation.json",
            "artifacts/patch-receipt.json", "artifacts/candidate-pom.patch",
            "petclinic-baseline/target/bom.json", "petclinic-candidate/target/bom.json"
    };
    private EvidenceBundleReview() {}

    public static Map<String,Object> review(byte[] zip, String expectedDigest) {
        require(zip != null && zip.length > 0 && zip.length <= MAX_ZIP_BYTES, "Archive ZIP vide ou supérieure à 2 Mio");
        require(expectedDigest != null && expectedDigest.matches("[0-9a-f]{64}"), "Empreinte SHA-256 externe requise (64 caractères hexadécimaux minuscules)");
        Map<String,byte[]> files = unzip(zip);
        byte[] manifestBytes = content(files, "manifest.json");
        require(digest(manifestBytes).equals(expectedDigest), "Empreinte du manifeste différente de l'empreinte attendue");
        Map<String,Object> manifest = parseObject(manifestBytes);
        require("0.9".equals(str(manifest.get("schemaVersion"))), "Version du manifeste non prise en charge");
        Map<String,Object> context = object(manifest.get("context"));
        require(SOURCE_SHA.equals(str(context.get("sourceCommit"))) && "PINNED_PUBLIC_PETCLINIC_ONLY".equals(str(context.get("scope"))), "Source du pipeline non autorisée");
        String event = str(context.get("event"));
        require(event.equals("push") || event.equals("workflow_dispatch"), "Événement du pipeline non autorisé");
        require((event.equals("workflow_dispatch")) == Boolean.TRUE.equals(context.get("manualAcknowledgement")), "Déclaration d'autorisation manuelle incohérente");
        String workflowSha = str(context.get("workflowHeadSha"));
        require(workflowSha.matches("[0-9a-f]{40}") && str(context.get("runId")).matches("[1-9][0-9]*")
                && str(context.get("runAttempt")).matches("[1-9][0-9]*"), "Contexte GitHub incomplet");

        List<Object> records = array(manifest.get("files"));
        require(records.size() >= 8 && records.size() <= 32, "Nombre de preuves invalide");
        long bytesVerified = 0;
        List<String> names = new ArrayList<>();
        for (Object raw : records) {
            Map<String,Object> record = object(raw);
            String name = str(record.get("path"));
            require(!name.isEmpty() && allowed(name) && !name.equals("manifest.json"), "Nom de preuve non autorisé");
            names.add(name);
            byte[] data = content(files,name);
            long declaredSize = integer(record.get("size"), "taille de preuve");
            require(declaredSize == data.length && digest(data).equals(str(record.get("sha256"))), "Taille ou empreinte incorrecte : " + name);
            bytesVerified += data.length;
        }
        require(bytesVerified <= MAX_TOTAL_BYTES, "Preuves trop volumineuses");
        List<String> sorted = new ArrayList<>(names); sorted.sort(String::compareTo);
        require(sorted.equals(names) && new HashSet<>(names).size() == names.size(), "Manifeste non trié ou contenant des doublons");
        require(files.size() == names.size() + 1 && files.keySet().containsAll(names), "Fichiers supplémentaires ou manquants dans l'archive");
        for (String required : REQUIRED) require(names.contains(required), "Fichier de preuve manquant : " + required);
        for (String label : List.of("baseline", "candidate")) {
            long count = names.stream().filter(n -> n.startsWith("petclinic-" + label + "/target/surefire-reports/TEST-")).count();
            require(count >= 1 && count <= 12, "Résultats Surefire manquants ou excessifs pour " + label);
        }

        Map<String,Object> report = parseObject(content(files, "artifacts/remediation-validation.json"));
        Map<String,Object> sandbox = parseObject(content(files, "artifacts/sandbox-validation.json"));
        Map<String,Object> receipt = parseObject(content(files, "artifacts/patch-receipt.json"));
        require(SOURCE.equals(str(report.get("source"))) && SOURCE_SHA.equals(str(report.get("sourceCommit"))), "Rapport incompatible avec PetClinic épinglé");
        require("PASS".equals(str(report.get("buildAndInventoryGate"))) && array(report.get("issues")).isEmpty()
                && Boolean.FALSE.equals(report.get("automaticPatchOrPullRequest")), "La validation du build ou de l'inventaire a échoué");
        require(SOURCE.equals(str(receipt.get("source"))) && SOURCE_SHA.equals(str(receipt.get("sourceCommit")))
                && PACKAGE.equals(str(receipt.get("coordinate"))) && BEFORE.equals(str(receipt.get("from")))
                && AFTER.equals(str(receipt.get("to"))) && Boolean.FALSE.equals(receipt.get("automaticallyAppliedToCustomerRepository")), "Reçu de modification non autorisé");
        Map<String,Object> patch = object(report.get("patch"));
        require(PACKAGE.equals(str(patch.get("coordinate"))) && "webjars-bootstrap.version".equals(str(patch.get("property")))
                && BEFORE.equals(str(patch.get("from"))) && AFTER.equals(str(patch.get("to")) )
                && Boolean.FALSE.equals(patch.get("customerRepositoryModified")), "Modification Maven différente du scénario autorisé");
        String diff = new String(content(files,"artifacts/candidate-pom.patch"), StandardCharsets.UTF_8);
        List<String> removed = diff.lines().filter(line -> line.startsWith("-") && !line.startsWith("---")).toList();
        List<String> added = diff.lines().filter(line -> line.startsWith("+") && !line.startsWith("+++")).toList();
        require(diff.contains("diff --git a/pom.xml b/pom.xml") && removed.equals(List.of("-    <webjars-bootstrap.version>5.3.8</webjars-bootstrap.version>"))
                && added.equals(List.of("+    <webjars-bootstrap.version>5.3.9</webjars-bootstrap.version>")), "Diff POM non autorisé");

        Map<String,Set<String>> baseline = inventory(content(files,"petclinic-baseline/target/bom.json"));
        Map<String,Set<String>> candidate = inventory(content(files,"petclinic-candidate/target/bom.json"));
        require(Set.of(BEFORE).equals(baseline.get(PACKAGE)) && Set.of(AFTER).equals(candidate.get(PACKAGE)), "Versions du SBOM incompatibles");
        List<Map<String,Object>> changed = new ArrayList<>();
        Set<String> allNames = new TreeSet<>(baseline.keySet());allNames.addAll(candidate.keySet());
        for (String key : allNames) if (!baseline.getOrDefault(key,Set.of()).equals(candidate.getOrDefault(key,Set.of()))) {
            changed.add(Map.of("coordinate",key,"before",new ArrayList<>(baseline.getOrDefault(key,Set.of())),"after",new ArrayList<>(candidate.getOrDefault(key,Set.of()))));
        }
        require(changed.size() == 1 && PACKAGE.equals(changed.get(0).get("coordinate")), "Autres dépendances modifiées ou supprimées");
        Map<String,Object> inv = object(report.get("inventory"));
        require(integer(inv.get("baselineComponents"),"total de base") == baseline.size()
                && integer(inv.get("candidateComponents"),"total candidat") == candidate.size()
                && integer(inv.get("changedCount"),"changements") == 1
                && Boolean.FALSE.equals(inv.get("truncated")), "Inventaire incomplet ou modifié");
        List<Object> invChanges = array(inv.get("changedCoordinates"));
        require(invChanges.size()==1, "Rapport de comparaison inattendu");
        Map<String,Object> entry = object(invChanges.get(0));
        require(PACKAGE.equals(str(entry.get("coordinate"))) && List.of(BEFORE).equals(array(entry.get("before")))
                && List.of(AFTER).equals(array(entry.get("after"))), "Le résumé des différences ne correspond pas au SBOM");

        Map<String,Object> testInfo = object(report.get("tests"));
        require("success".equals(str(testInfo.get("baselineStep"))) && "success".equals(str(testInfo.get("candidateStep"))), "Étape de tests non réussie");
        Map<String,Object> baselineTests = testCounts(files, "baseline", names);
        Map<String,Object> candidateTests = testCounts(files, "candidate", names);
        for (String label : List.of("baseline", "candidate")) {
            Map<String,Object> actual = label.equals("baseline") ? baselineTests : candidateTests;
            Map<String,Object> stated = object(testInfo.get(label));
            for (String key : List.of("tests","failures","errors","skipped","files")) require(integer(stated.get(key),key) == (long)actual.get(key), "Résultats de tests incohérents : " + label + "/" + key);
            require((long)actual.get("tests") > 0 && (long)actual.get("failures") == 0 && (long)actual.get("errors") == 0, "Tests manquants ou échoués : " + label);
        }

        require(SOURCE.equals(str(sandbox.get("source"))) && SOURCE_SHA.equals(str(sandbox.get("sourceCommit")))
                && "OFFLINE_CONSTRAINED_REPLAY_PASS".equals(str(sandbox.get("verdict"))) && integer(sandbox.get("exitCode"),"code de sortie") == 0
                && "none".equals(str(sandbox.get("network"))) && "ALL".equals(str(sandbox.get("capabilitiesDropped")))
                && Boolean.TRUE.equals(sandbox.get("rootFilesystemReadOnly")) && Boolean.TRUE.equals(sandbox.get("nonRoot"))
                && Boolean.TRUE.equals(sandbox.get("noNewPrivileges")) && Boolean.TRUE.equals(sandbox.get("trustedPublicCommitOnly"))
                && Boolean.FALSE.equals(sandbox.get("untrustedCustomerCodeAllowed")), "Preuves d'isolation Docker insuffisantes");
        require(str(sandbox.get("imageId")).matches("sha256:[0-9a-f]{64}"), "ID immuable d'image Docker absent");
        Map<String,Object> security = object(report.get("security"));
        String osv = str(security.get("status"));
        require(Set.of("NOT_CHECKED","INCONCLUSIVE","CHECKED_COORDINATE_ONLY").contains(osv), "État OSV non reconnu");
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("status", "EVIDENCE_CONSISTENT_UNATTESTED");
        result.put("source", SOURCE); result.put("sourceCommit", SOURCE_SHA);
        result.put("workflowHeadSha", workflowSha); result.put("runId", str(context.get("runId")));
        result.put("manifestSha256", expectedDigest);
        result.put("filesVerified", names.size()); result.put("bytesVerified", bytesVerified);
        result.put("change", Map.of("coordinate", PACKAGE, "before", BEFORE, "after", AFTER));
        result.put("tests", Map.of("baseline",baselineTests,"candidate",candidateTests));
        result.put("dockerReplay", Map.of("status","PASS", "network","none"));
        result.put("osv", Map.of("status",osv, "noLongerMatched",Json.arrayOrEmpty(security.get("noLongerMatched")),
                "newMatches",Json.arrayOrEmpty(security.get("newMatches"))));
        result.put("notice", "Preuves cohérentes avec l'empreinte fournie, sans signature indépendante de GitHub, sans validation de compatibilité de production et sans autorisation de code client.");
        return result;
    }

    private static Map<String,byte[]> unzip(byte[] data) {
        Map<String,byte[]> result = new HashMap<>();
        long size = 0;int count=0;
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(data), StandardCharsets.UTF_8)) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                count++;
                require(count <= MAX_FILES, "Nombre d'entrées ZIP dépassé");
                String name = entry.getName();
                require(!entry.isDirectory() && allowed(name), "Entrée ZIP non autorisée");
                require(!result.containsKey(name), "Entrée ZIP dupliquée");
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buffer = new byte[8192];int n;
                while ((n = zip.read(buffer)) != -1) {
                    size += n;
                    require(size <= MAX_TOTAL_BYTES && out.size() + n <= MAX_FILE_BYTES, "Archive ZIP décompressée trop volumineuse");
                    out.write(buffer,0,n);
                }
                result.put(name, out.toByteArray());
                zip.closeEntry();
            }
        } catch (IOException ex) { throw new IllegalArgumentException("Archive ZIP invalide",ex); }
        require(!result.isEmpty(), "Archive ZIP sans preuves");
        return result;
    }
    private static boolean allowed(String name) {
        if (name == null || name.length() > 200 || name.contains("\\") || name.contains("..") || name.startsWith("/") || name.contains(":")) return false;
        if (name.equals("manifest.json")) return true;
        for (String s : REQUIRED) if (name.equals(s)) return true;
        return name.matches("petclinic-(baseline|candidate)/target/surefire-reports/TEST-[A-Za-z0-9._-]+\\.xml");
    }
    private static byte[] content(Map<String,byte[]> files,String path) {
        byte[] content = files.get(path);
        require(content != null, "Fichier manquant : " + path);
        return content;
    }
    private static Map<String,Object> parseObject(byte[] value) {return Json.object(Json.parse(new String(value,StandardCharsets.UTF_8)));}
    private static Map<String,Object> object(Object v) {return Json.object(v);}
    private static List<Object> array(Object v) {return Json.array(v);}
    private static String str(Object v) {return v instanceof String s ? s : "";}
    private static long integer(Object v,String label) {require(v instanceof Number, "Nombre attendu : "+label);long n=((Number)v).longValue();require(n>=0 && (v instanceof java.math.BigDecimal ? ((java.math.BigDecimal)v).compareTo(java.math.BigDecimal.valueOf(n)) == 0 : ((Number)v).doubleValue()==n),"Nombre invalide : "+label);return n;}
    private static String digest(byte[] raw) {try {return java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));}catch(NoSuchAlgorithmException ex){throw new IllegalStateException(ex);}}
    private static void require(boolean passed,String reason){if(!passed)throw new IllegalArgumentException(reason);}

    private static Map<String,Set<String>> inventory(byte[] data){
        Map<String,Object> bom=parseObject(data);
        require("CycloneDX".equals(str(bom.get("bomFormat"))) && str(bom.get("specVersion")).startsWith("1."),"SBOM non CycloneDX");
        List<Object> components=array(bom.get("components"));
        require(components.size() <= 10000,"SBOM surdimensionné");
        Map<String,Set<String>> result = new TreeMap<>();
        for(Object item:components) if(item instanceof Map<?,?> raw){
            Map<String,Object> component=Json.object(raw);
            String group=str(component.get("group")),name=str(component.get("name")),version=str(component.get("version"));
            if(!group.isEmpty()&&!name.isEmpty()&&!version.isEmpty()) result.computeIfAbsent(group+":"+name,k->new TreeSet<>()).add(version);
        }
        return result;
    }
    private static Map<String,Object> testCounts(Map<String,byte[]> files,String label,List<String> names){
        long tests=0,failures=0,errors=0,skipped=0,number=0;
        for(String name:names) if(name.startsWith("petclinic-"+label+"/target/surefire-reports/TEST-")){
            number++;
            try {
                var f=DocumentBuilderFactory.newInstance();
                f.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
                f.setFeature("http://xml.org/sax/features/external-general-entities",false);
                f.setFeature("http://xml.org/sax/features/external-parameter-entities",false);
                f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true);
                f.setXIncludeAware(false);f.setExpandEntityReferences(false);
                f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
                Element root=f.newDocumentBuilder().parse(new ByteArrayInputStream(content(files,name))).getDocumentElement();
                List<Element> suites = new ArrayList<>();
                if("testsuite".equals(root.getTagName()))suites.add(root);
                else if("testsuites".equals(root.getTagName())){
                    NodeList nodes=root.getElementsByTagName("testsuite");
                    for(int i=0;i<nodes.getLength();i++)suites.add((Element)nodes.item(i));
                }else throw new IllegalArgumentException("XML Surefire inattendu");
                require(!suites.isEmpty(),"Rapport de test vide");
                for(Element suite:suites){tests+=Long.parseLong(suite.getAttribute("tests"));failures+=Long.parseLong(suite.getAttribute("failures"));errors+=Long.parseLong(suite.getAttribute("errors"));skipped+=Long.parseLong(suite.getAttribute("skipped"));}
            } catch (Exception ex){throw new IllegalArgumentException("Résultat Surefire XML invalide : " + name,ex);}
        }
        return Map.of("tests",tests,"failures",failures,"errors",errors,"skipped",skipped,"files",number);
    }
}