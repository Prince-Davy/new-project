package com.legacyguard;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** Real Maven evidence from a pinned, trusted open-source project in GitHub CI only. */
public final class MavenEvidencePetclinicSmoke {
    public static void main(String[] args) throws Exception {
        if(args.length!=4)throw new IllegalArgumentException("Expected CycloneDX SBOM, Maven tree, effective POM, result JSON paths");
        String sbom=Files.readString(Path.of(args[0]));
        Map<String,Object> tree=Json.object(Json.parse(Files.readString(Path.of(args[1]))));
        String effective=Files.readString(Path.of(args[2]));
        var scan=new ScanEngine().scan(sbom,false);
        var analysis=MavenEvidence.analyze(scan.toMap(true),Map.of("dependencyTree",tree,"effectivePom",effective));
        var summary=Json.object(analysis.get("summary"));
        int count=((Number)summary.get("uniqueResolvedEntries")).intValue();
        int matched=((Number)summary.get("matchedSbom")).intValue();
        if(!"TREE_AND_EFFECTIVE_POM".equals(analysis.get("status"))||count<10||matched<5)
            throw new AssertionError("Insufficient real Maven evidence coverage: "+summary);
        if(Boolean.TRUE.equals(analysis.get("verifiedCompatibility")))throw new AssertionError("Compatibility was not tested");
        var reconciliation=Json.object(analysis.get("inventoryReconciliation"));
        var inventoryStats=Json.object(reconciliation.get("summary"));
        if(((Number)inventoryStats.get("resolvedTreeEntries")).intValue()!=count
                || ((Number)inventoryStats.get("exactMatches")).intValue()<5)
            throw new AssertionError("V1.5 inventory reconciliation missing real Maven matches: "+inventoryStats);
        if(Boolean.TRUE.equals(reconciliation.get("verified"))
                || Boolean.TRUE.equals(Json.object(reconciliation.get("context")).get("sameRevisionVerified")))
            throw new AssertionError("File-based inventory comparison cannot attest source provenance");
        Files.writeString(Path.of(args[3]),Json.stringify(analysis));
        System.out.println("PASS real PetClinic Maven tree: "+count+" resolved entries, "+matched+" exact SBOM matches");
    }
}