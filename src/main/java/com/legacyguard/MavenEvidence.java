package com.legacyguard;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

/**
 * V0.6: read-only reconciliation of Maven-produced dependency:tree JSON,
 * effective-pom XML and an existing CycloneDX scan. Never executes Maven.
 * Does not prove runtime reachability, binary compatibility or vulnerability fixes.
 */
public final class MavenEvidence {
    private MavenEvidence() {}
    private static final int MAX_NODES = 10_000;
    private static final int MAX_DISPLAY = 300;
    private static final int MAX_POM_DEPENDENCIES = 10_000;

    public static Map<String,Object> analyze(Map<String,Object> scan, Map<String,Object> input) {
        if (!input.containsKey("dependencyTree") || !(input.get("dependencyTree") instanceof Map<?,?>))
            throw new IllegalArgumentException("dependencyTree JSON object is required; run Maven dependency:tree with outputType=json");
        Map<String,Object> tree = Json.object(input.get("dependencyTree"));
        // Clear error for accidental CycloneDX uploads; the selected input must be
        // raw Maven dependency:tree JSON, not the SBOM that was scanned earlier.
        if ("CycloneDX".equalsIgnoreCase(Json.string(tree.get("bomFormat"))))
            throw new IllegalArgumentException("Fichier CycloneDX détecté dans « Arbre résolu ». "
                    + "Ce champ attend dependency:tree au format JSON Maven, par exemple samples/maven-demo-tree.json, "
                    + "et non un SBOM CycloneDX.");
        if (tree.get("dependencyTree") instanceof Map<?,?>)
            throw new IllegalArgumentException("Arbre Maven encapsulé dans « dependencyTree ». "
                    + "Sélectionner le fichier JSON brut généré par Maven (groupId et artifactId à la racine).");
        String pom = Json.string(input.get("effectivePom"));
        if (pom.length() > 1_500_000) throw new IllegalArgumentException("Effective POM XML exceeds 1.5 million characters");
        Map<String,String> managed = pom.isBlank() ? Map.of() : effectivePomManagement(pom);
        Set<String> directPom = pom.isBlank() ? Set.of() : effectivePomDirect(pom);
        Map<String,Set<String>> sbom = new LinkedHashMap<>();
        for (Object x : Json.arrayOrEmpty(scan.get("components"))) {
            Map<String,Object> c = Json.objectOrEmpty(x);
            String ga = coordinate(c.get("group"), c.get("name"));
            String version = Json.string(c.get("version"));
            if (!ga.isBlank() && !version.isBlank()) sbom.computeIfAbsent(ga, k -> new LinkedHashSet<>()).add(version);
        }
        String rootGroup = shortString(tree.get("groupId")), rootArtifact = shortString(tree.get("artifactId"));
        if (rootGroup.isBlank() || rootArtifact.isBlank()) {
            String missing = rootGroup.isBlank() && rootArtifact.isBlank()
                    ? "groupId et artifactId" : rootGroup.isBlank() ? "groupId" : "artifactId";
            throw new IllegalArgumentException("Arbre Maven invalide : " + missing
                    + " absent(s) à la racine du fichier JSON. "
                    + "Vérifier que le fichier provient de Maven dependency:tree avec -DoutputType=json.");
        }
        // Project/module names alone are not proof of shared provenance. If clearly different,
        // refuse to store a misleading comparison until the operator explicitly acknowledges it.
        String scanProject = Json.string(scan.get("project")).trim();
        boolean namedProject = !scanProject.isBlank() && !"Imported SBOM".equals(scanProject);
        boolean differentProject = namedProject && !scanProject.equalsIgnoreCase(rootArtifact);
        boolean acknowledged = false;
        String mismatchReason = "";
        if (differentProject) {
            acknowledged = Boolean.TRUE.equals(input.get("acknowledgeProjectMismatch"));
            mismatchReason = Json.string(input.get("projectMismatchReason")).strip();
            if (!acknowledged)
                throw new IllegalArgumentException("Le projet SBOM et l'artifactId racine Maven sont différents ; "
                        + "comparaison bloquée jusqu'à une confirmation explicite du cas multi-module.");
            if (mismatchReason.length() < 12 || mismatchReason.length() > 240)
                throw new IllegalArgumentException("Préciser une justification de 12 à 240 caractères pour le rapprochement de modules différents.");
        }
        String declaredCommit = Json.string(input.get("declaredGitCommit")).strip();
        if (!declaredCommit.isBlank() && !declaredCommit.matches("[a-fA-F0-9]{7,40}"))
            throw new IllegalArgumentException("Git commit déclaré : 7 à 40 caractères hexadécimaux attendus.");
        record Pending(Map<String,Object> node, String parent, int depth) {}
        ArrayDeque<Pending> queue = new ArrayDeque<>();
        for (Object child : Json.arrayOrEmpty(tree.get("children")))
            queue.add(new Pending(Json.object(child), rootGroup + ":" + rootArtifact, 1));
        LinkedHashMap<String,Map<String,Object>> selected = new LinkedHashMap<>();
        Map<String,Set<String>> variants = new LinkedHashMap<>();
        int direct=0, transitive=0, omitted=0, exact=0, mismatch=0, absent=0;
        int processed=0;
        while (!queue.isEmpty()) {
            if (++processed > MAX_NODES) throw new IllegalArgumentException("Maven tree exceeds 10000 nodes");
            Pending p = queue.removeFirst();
            if (p.depth() > 60) throw new IllegalArgumentException("Maven tree exceeds 60 levels");
            Map<String,Object> n = p.node();
            String ga = coordinate(n.get("groupId"), n.get("artifactId"));
            String version = shortString(n.get("version"));
            if (ga.isBlank() || version.isBlank()) throw new IllegalArgumentException("Maven tree contains a dependency without groupId, artifactId or version");
            // Some Maven plugin modes include omitted nodes: never count them as selected.
            if (Boolean.TRUE.equals(n.get("omitted")) || !Json.string(n.get("omitted")).isBlank()
                    && !"false".equalsIgnoreCase(Json.string(n.get("omitted")))) { omitted++; continue; }
            String key = ga + "\u0000" + version;
            variants.computeIfAbsent(ga,k->new LinkedHashSet<>()).add(version);
            if (!selected.containsKey(key)) {
                String status = !sbom.containsKey(ga) ? "MISSING_FROM_SBOM" :
                        sbom.get(ga).contains(version) ? "MATCH" : "VERSION_MISMATCH";
                switch(status) {case "MATCH" -> exact++; case "VERSION_MISMATCH" -> mismatch++; default -> absent++;}
                Map<String,Object> row = new LinkedHashMap<>();
                row.put("component",ga); row.put("resolvedVersion",version);
                row.put("scope", shortString(n.get("scope")));
                row.put("classification",p.depth()==1?"DIRECT_TREE":"TRANSITIVE_TREE");
                row.put("depth",p.depth()); row.put("exampleParent",p.parent());
                row.put("sbomVersions",List.copyOf(sbom.getOrDefault(ga,Set.of())));
                row.put("comparison",status);
                row.put("managedVersion",managed.getOrDefault(ga,""));
                row.put("managementMatch", !managed.containsKey(ga)?"NOT_IN_EFFECTIVE_MANAGEMENT":
                        managed.get(ga).equals(version)?"MATCH":"DIFFERS_REVIEW_OVERRIDE");
                row.put("effectivePomDirect",directPom.contains(ga));
                selected.put(key,row);
                if (p.depth()==1) direct++; else transitive++;
            }
            for (Object child : Json.arrayOrEmpty(n.get("children")))
                queue.addLast(new Pending(Json.object(child),ga,p.depth()+1));
        }
        int onlySbom=0;
        for (var entry : sbom.entrySet()) for (String ver : entry.getValue())
            if (!selected.containsKey(entry.getKey()+"\u0000"+ver)) onlySbom++;
        int managedMatches=0, managedDiffers=0;
        for (Map<String,Object> row : selected.values()) {
            if ("MATCH".equals(row.get("managementMatch"))) managedMatches++;
            if ("DIFFERS_REVIEW_OVERRIDE".equals(row.get("managementMatch"))) managedDiffers++;
        }
        List<Map<String,Object>> rows = new ArrayList<>(selected.values());
        rows.sort(Comparator.comparing((Map<String,Object> r)->"MATCH".equals(r.get("comparison"))?1:0)
                .thenComparing(r -> String.valueOf(r.get("component"))));
        List<Map<String,Object>> multipleVersions = new ArrayList<>();
        for (var entry : variants.entrySet()) if (entry.getValue().size()>1)
            multipleVersions.add(Map.of("component",entry.getKey(),"versions",List.copyOf(entry.getValue())));
        multipleVersions.sort(Comparator.comparing(m->String.valueOf(m.get("component"))));
        Map<String,Object> summary = new LinkedHashMap<>();
        summary.put("uniqueResolvedEntries",selected.size()); summary.put("direct",direct); summary.put("transitive",transitive);
        summary.put("omittedNodes",omitted); summary.put("matchedSbom",exact);
        summary.put("versionMismatches",mismatch); summary.put("missingFromSbom",absent);
        summary.put("sbomEntriesNotMatchedInTree",onlySbom);
        summary.put("effectivePomManagedCoordinates",managed.size());
        summary.put("managedVersionMatches",managedMatches); summary.put("managedVersionDifferences",managedDiffers);
        summary.put("multipleVersionsInTree",multipleVersions.size());
        Map<String,Object> response = new LinkedHashMap<>();
        response.put("status",pom.isBlank()?"TREE_ONLY":"TREE_AND_EFFECTIVE_POM");
        response.put("project",Json.string(scan.get("project")));
        response.put("treeRoot",rootGroup+":"+rootArtifact);
        response.put("source","MAVEN_USER_GENERATED_ARTIFACTS");
        response.put("verifiedCompatibility",false);
        // Fingerprints of the exact JSON value/XML text received by this local importer,
        // not signed provenance nor evidence that SBOM and Maven outputs share a revision.
        Map<String,Object> trace = new LinkedHashMap<>();
        trace.put("scanProject",scanProject);
        trace.put("mavenRoot",rootGroup + ":" + rootArtifact);
        trace.put("mavenRootVersion",shortString(tree.get("version")));
        trace.put("projectIdentity",!namedProject?"UNKNOWN":differentProject?"DIFFERENT":"NAME_MATCH");
        trace.put("crossModuleAcknowledged",acknowledged);
        trace.put("crossModuleReason",mismatchReason);
        trace.put("declaredGitCommit",declaredCommit);
        trace.put("declaredGitCommitVerified",false);
        trace.put("dependencyTreeContentSha256",digest(Json.stringify(tree)));
        trace.put("effectivePomTextSha256",pom.isBlank()?"":digest(pom));
        trace.put("importedAt",Instant.now().toString());
        trace.put("artifactOriginVerified",false);
        trace.put("sameRevisionVerified",false);
        response.put("importTrace",trace);
        // V1.5: separate, two-way inventory observations. Existing V0.6 fields stay stable.
        response.put("inventoryReconciliation",
                InventoryReconciliation.analyze(scan, selected, rootArtifact));
        response.put("summary",summary);
        response.put("components",rows.subList(0,Math.min(rows.size(),MAX_DISPLAY)));
        response.put("componentsTruncated",rows.size()>MAX_DISPLAY);
        response.put("versionVariants",multipleVersions.subList(0,Math.min(multipleVersions.size(),80)));
        response.put("warnings",List.of(
                "Comparaison des fichiers Maven fournis et du SBOM enregistre : scopes, profils, modules et dates doivent correspondre.",
                "Un effective-pom decrit les versions gerees, mais ne permet pas d'attribuer de facon certaine leur origine a un BOM.",
                "Un ecart de version geree peut provenir d'une surcharge explicite et ne prouve pas un conflit Maven.",
                "Aucun build, test, rescan OSV ou controle de compatibilite de version cible n'a ete execute par LegacyGuard."
        ));
        return response;
    }

    private static String digest(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static Map<String,String> effectivePomManagement(String xml) {
        Element root = parsePom(xml);
        Element dm = child(root,"dependencyManagement");
        Element deps = dm==null?null:child(dm,"dependencies");
        return readPomDependencies(deps);
    }
    private static Set<String> effectivePomDirect(String xml) {
        Element root = parsePom(xml);
        Element deps = child(root,"dependencies");
        return Set.copyOf(readPomDependencies(deps).keySet());
    }
    private static Element parsePom(String xml) {
        if (xml.isBlank()) throw new IllegalArgumentException("Empty effective POM");
        try {
            DocumentBuilderFactory f=DocumentBuilderFactory.newInstance();
            f.setNamespaceAware(false);
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
            f.setFeature("http://xml.org/sax/features/external-general-entities",false);
            f.setFeature("http://xml.org/sax/features/external-parameter-entities",false);
            f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd",false);
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true);
            f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");
            f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
            f.setXIncludeAware(false); f.setExpandEntityReferences(false);
            var builder=f.newDocumentBuilder();
            builder.setErrorHandler(new org.xml.sax.helpers.DefaultHandler(){
                @Override public void fatalError(org.xml.sax.SAXParseException e) throws org.xml.sax.SAXException {throw e;}
            });
            Element root=builder.parse(new InputSource(new StringReader(xml))).getDocumentElement();
            if(root==null||!"project".equals(root.getTagName())) throw new IllegalArgumentException("Expected Maven effective-pom <project> XML");
            return root;
        } catch (IllegalArgumentException ex) {throw ex;}
        catch (Exception ex) {throw new IllegalArgumentException("Invalid or unsafe effective POM XML");}
    }
    private static Map<String,String> readPomDependencies(Element container) {
        Map<String,String> result=new LinkedHashMap<>();
        if(container==null) return result;
        for(Element d: children(container,"dependency")) {
            if(result.size()>=MAX_POM_DEPENDENCIES) throw new IllegalArgumentException("Effective POM has too many dependencies");
            String ga=coordinate(text(d,"groupId"),text(d,"artifactId"));
            if(!ga.isBlank())result.putIfAbsent(ga,shortString(text(d,"version")));
        }
        return result;
    }
    private static Element child(Element parent,String name) {
        if(parent==null)return null;
        NodeList list=parent.getChildNodes();
        for(int i=0;i<list.getLength();i++) if(list.item(i) instanceof Element e && name.equals(e.getTagName())) return e;
        return null;
    }
    private static List<Element> children(Element parent,String name) {
        List<Element> items=new ArrayList<>();
        if(parent==null)return items;
        NodeList list=parent.getChildNodes();
        for(int i=0;i<list.getLength();i++) if(list.item(i) instanceof Element e && name.equals(e.getTagName())) items.add(e);
        return items;
    }
    private static String text(Element parent,String name) {Element c=child(parent,name);return c==null?"":c.getTextContent().trim();}
    private static String shortString(Object raw) {String s=Json.string(raw).trim();return s.length()>250?s.substring(0,250):s;}
    private static String coordinate(Object group,Object artifact) {
        String g=shortString(group),a=shortString(artifact);
        return g.isBlank()||a.isBlank()?"":g+":"+a;
    }
}