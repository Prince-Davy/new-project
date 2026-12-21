package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.nio.file.Path;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Core (3.0, lot 1B): what the core asks of the optional modules, and how it finds them. The core never names a
 * module's class in its code: a module is loaded by name, only once the capability it serves has been decided as
 * allowed for this distribution and mission, so a JAR built without that module neither contains nor looks for it.
 * A module that should be there and is not is a refusal (exit code 4, HTTP 403), never a silent fallback.
 */
public final class Modules {
    private Modules() {}

    /** Turns a CycloneDX SBOM into a report. The core one ({@link SbomInventory}) is offline only. */
    public interface Analyzer {
        Scan scan(String sbom, boolean online);
        /** Network requests sent again by this analyzer (none offline). */
        default int networkRetries() { return 0; }
    }

    /** Module java-analysis: checks on OSV a version the remediation worksheet proposes. */
    public interface CandidateCheck {
        Map<String,Object> verify(Scan scan, String coordinate, String installed, String candidate);
    }

    /** Module java-patch: patches computed in memory (API) or written next to the project (command line). */
    public interface Patches {
        /** One pom.xml sent by the interface. */
        Map<String,Object> pom(String pom, Scan scan, String mode);
        /** The build files of a project sent by the interface: {"files":[{"path","content"}],"omitted":{…}}. */
        Map<String,Object> project(Map<String,Object> body, Scan scan, String mode);
        /** Command line --patch-pom: a pom.xml or a project folder; returns the exit code (0, or 3 when incomplete). */
        int write(Path target, Scan scan, String mode, Path out, boolean force) throws Exception;
    }

    /** Module java-build: init (build of the project, analysis, report, patch) and init --open. */
    public interface Init {
        /** Returns the exit code; with --open, serves the report until the process is stopped. */
        int run(Path dir, String mode, boolean online, boolean force, boolean open, Consumer<String> out) throws Exception;
    }

    static final String ONLINE_ANALYZER = "com.legacyguard.ScanEngine";
    static final String CANDIDATE_CHECK = "com.legacyguard.CandidateVerifier";
    static final String PATCHES = "com.legacyguard.PatchCommand";
    static final String INIT = "com.legacyguard.InitCommand";

    /** The analyzer for a server or a command: the online one only when this run may analyse online, else the core inventory. */
    static Analyzer analyzer(Capabilities capabilities) {
        if (!capabilities.effective().contains(Capabilities.Capability.ANALYSIS_ONLINE)) return new SbomInventory();
        return load(capabilities, Capabilities.Operation.SBOM_ANALYSE_ONLINE, ONLINE_ANALYZER, Analyzer.class);
    }

    static CandidateCheck candidates(Capabilities capabilities) {
        return load(capabilities, Capabilities.Operation.TARGET_VERIFY, CANDIDATE_CHECK, CandidateCheck.class);
    }

    static Patches patches(Capabilities capabilities, Capabilities.Operation op) {
        return load(capabilities, op, PATCHES, Patches.class);
    }

    static Init init(Capabilities capabilities, Capabilities.Operation op) {
        return load(capabilities, op, INIT, Init.class);
    }

    /** Decided first (refused before any class is looked up), then loaded; absent: refused as not installed. */
    private static <T> T load(Capabilities capabilities, Capabilities.Operation op, String name, Class<T> type) {
        capabilities.require(op);
        try {
            return type.cast(Class.forName(name).getDeclaredConstructor().newInstance());
        } catch (ReflectiveOperationException | LinkageError | ClassCastException ex) {
            throw new Capabilities.Refused("Fonction module non installé dans cette distribution (« " + capabilities.distribution().id()
                    + " ») : " + op.uses().stream().map(Capabilities.Capability::label).reduce((a, b) -> a + ", " + b).orElse("") + ".");
        }
    }
}
