package com.acme.shop.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import org.apache.commons.compress.archivers.zip.ZipArchiveInputStream;
import org.apache.commons.io.IOUtils;
import org.apache.commons.text.StringEscapeUtils;
import org.yaml.snakeyaml.Yaml;
import java.io.ByteArrayInputStream;
import java.util.List;

public final class Catalog {
    private Catalog() {}
    public static List<String> names() { return ImmutableList.of(StringEscapeUtils.escapeHtml4("<café>")); }
    public static String json(Object o) throws Exception { return new ObjectMapper().writeValueAsString(o); }
    public static Object yaml(String s) { return new Yaml().load(s); }
    public static byte[] read(byte[] zip) throws Exception {
        try (var in = new ZipArchiveInputStream(new ByteArrayInputStream(zip))) { in.getNextZipEntry(); return IOUtils.toByteArray(in); }
    }
}
