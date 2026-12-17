package com.legacyguard;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** Local, atomic, per-scan derived evidence storage. Never saves raw effective POM/XML. */
public final class MavenEvidenceStore {
    private final Path directory;
    public MavenEvidenceStore(Path directory) throws IOException {
        this.directory=directory.toAbsolutePath().normalize();
        Files.createDirectories(this.directory);
    }
    private Path file(String id) {
        try {UUID.fromString(id);} catch(IllegalArgumentException ex){throw new IllegalArgumentException("Invalid scan ID");}
        return directory.resolve(id+".json");
    }
    public void save(String id,Map<String,Object> analysis) throws IOException {
        Path target=file(id),temp=Files.createTempFile(directory,"evidence-",".tmp");
        try {
            String data=Json.stringify(analysis);
            if(data.getBytes(StandardCharsets.UTF_8).length>2*1024*1024)
                throw new IllegalArgumentException("Maven analysis exceeds 2 MiB size cap");
            Files.writeString(temp,data,StandardCharsets.UTF_8);
            try{Files.move(temp,target,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);}
            catch(java.nio.file.AtomicMoveNotSupportedException ex){Files.move(temp,target,StandardCopyOption.REPLACE_EXISTING);}
        }finally{Files.deleteIfExists(temp);}
    }
    public Optional<Map<String,Object>> find(String id) throws IOException {
        Path path=file(id);
        if(!Files.isRegularFile(path))return Optional.empty();
        return Optional.of(Json.object(Json.parse(Files.readString(path,StandardCharsets.UTF_8))));
    }
    public void delete(String id) throws IOException {Files.deleteIfExists(file(id));}
}