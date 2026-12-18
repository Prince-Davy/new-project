package com.legacyguard;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class Main {
    private Main() {}
    public static void main(String[] args) throws Exception {
        // JSON and messages are always UTF-8, whatever the terminal or CI locale (no "vuln?rabilit?s").
        System.setOut(new java.io.PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out), true,
                java.nio.charset.StandardCharsets.UTF_8));
        System.setErr(new java.io.PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.err), true,
                java.nio.charset.StandardCharsets.UTF_8));
        if (args.length > 0 && "--help".equals(args[0])) {
            System.out.println("Usage: java ... com.legacyguard.Main [--server PORT] | --scan FILE [--online]");
            return;
        }
        ScanEngine engine = new ScanEngine();
        if (args.length > 0 && "--scan".equals(args[0])) {
            if (args.length < 2) throw new IllegalArgumentException("Missing CycloneDX SBOM file path");
            String body = Files.readString(Path.of(args[1]), StandardCharsets.UTF_8);
            if (body.getBytes(StandardCharsets.UTF_8).length > 2 * 1024 * 1024) throw new IllegalArgumentException("SBOM exceeds 2 MiB");
            boolean online = java.util.Arrays.asList(args).contains("--online");
            var scan = engine.scan(body, online);
            System.out.println(Json.stringify(scan.toMap(true)));
            return;
        }
        int port = args.length >= 2 && "--server".equals(args[0]) ? Integer.parseInt(args[1]) : 8080;
        if (port < 0 || port > 65535) throw new IllegalArgumentException("Invalid server port");
        String dir = System.getenv().getOrDefault("LEGACYGUARD_DATA_DIR", "data/scans");
        ApiServer server = new ApiServer(port, Path.of("."), Path.of(dir), engine);
        Runtime.getRuntime().addShutdownHook(new Thread(server::close));
        server.start();
        server.printAccessCodes();
        System.out.println("LegacyGuard running on http://127.0.0.1:" + server.port());
        System.out.println("Local-only mode. Do NOT expose this service to the public Internet.");
        Thread.currentThread().join();
    }
}