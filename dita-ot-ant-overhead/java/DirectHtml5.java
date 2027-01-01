import static java.util.Map.entry;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.function.Predicate;
import java.util.stream.Stream;
import javax.xml.transform.stream.StreamSource;
import org.apache.commons.io.FilenameUtils;
import org.apache.tools.ant.util.FileNameMapper;
import org.dita.dost.log.StandardLogger;
import org.dita.dost.module.*;
import org.dita.dost.pipeline.PipelineHashIO;
import org.dita.dost.store.*;
import org.dita.dost.util.*;
import org.dita.dost.util.Job.FileInfo;
import org.dita.dost.writer.*;

/**
 * The DITA-OT 4.4.2 `html5` transtype as straight-line Java: same modules, same parameters, same order as
 * dita2html5 -> build-init, preprocess2, html5.topic, html5.map, html5.css, with no Ant project, build file,
 * property expansion or task. Default parameters only; plug-in extension points are not honoured.
 *
 * Usage: java -Ddita.dir=... [-Dstore=file|memory] [-Dparallel=true] [-Dtasktimer.out=prefix]
 *        DirectHtml5 input.ditamap filter.ditaval outDir tempDir
 */
public final class DirectHtml5 {
  static final String RELLINKS =
    "#default parent child sibling friend next previous cousin descendant sample external other";
  final Path dita = Paths.get(System.getProperty("dita.dir")).toAbsolutePath();
  final boolean parallel = Boolean.getBoolean("parallel");
  final File out, temp;
  final XMLUtils xml;
  final StandardLogger log = new StandardLogger(System.out, System.err, 1 /* MSG_WARN, as the CLI */, false);
  final Job job;
  final Map<String, Double> times = new LinkedHashMap<>();

  public static void main(String[] a) throws Exception {
    final long vm = java.lang.management.ManagementFactory.getRuntimeMXBean().getStartTime();
    final DirectHtml5 d = new DirectHtml5(new File(a[2]).getAbsoluteFile(), new File(a[3]).getAbsoluteFile());
    d.run(new File(a[0]).getAbsoluteFile(), new File(a[1]).getAbsoluteFile());
    final String t = System.getProperty("tasktimer.out");
    if (t != null) {
      try (var w = new java.io.PrintWriter(t + ".1.tsv", StandardCharsets.UTF_8)) {
        d.times.forEach((k, v) -> w.printf("%s\tpipeline\t%.1f\t1%n", k, v));
        w.printf("_jvm\tstart-to-finish\t%d\t1%n", System.currentTimeMillis() - vm);
      }
    }
    System.exit(0);
  }

  DirectHtml5(File out, File temp) throws IOException {
    this.out = out;
    this.temp = temp;
    Files.createDirectories(out.toPath());
    Files.createDirectories(temp.toPath());
    CatalogUtils.setDitaDir(dita.toFile());
    xml = new XMLUtils(); // must follow setDitaDir: it opens the catalog
    xml.setLogger(log);
    Files.writeString(
      temp.toPath().resolve(".job.xml"),
      "<job><property name=\"temp-file-name-scheme\"><string>org.dita.dost.module.reader.HashTempFileScheme</string></property></job>"
    );
    job = new Job(temp, "memory".equals(System.getProperty("store")) ? new CacheStore(temp, xml) : new StreamStore(temp, xml));
  }

  // --- one pipeline step

  void step(String name, AbstractPipelineModule m, Predicate<FileInfo> files, Object... kv) throws Exception {
    final PipelineHashIO in = new PipelineHashIO();
    in.setAttribute("basedir", dita.resolve("plugins/org.dita.base").toString());
    in.setAttribute("processing-mode", "lax");
    for (int i = 0; i < kv.length; i += 2) in.setAttribute((String) kv[i], String.valueOf(kv[i + 1]));
    if (files != null) m.setFileInfoFilter(files);
    if (!(m instanceof XmlFilterModule || m instanceof XsltModule)) m.setProcessingPipe(List.of());
    m.setLogger(log);
    m.setJob(job);
    m.setXmlUtils(xml);
    m.setProcessingMode(Configuration.Mode.LAX);
    final long t = System.nanoTime();
    m.execute(in);
    times.merge(name, (System.nanoTime() - t) / 1e6, Double::sum);
  }

  /** Some modules are package-private; DITA-OT's own factory instantiates them, as its Ant task does. */
  static AbstractPipelineModule mod(String name) throws Exception {
    return ModuleFactory.instance()
      .createModule(Class.forName("org.dita.dost.module." + name).asSubclass(AbstractPipelineModule.class));
  }

  AbstractPipelineModule par(AbstractPipelineModule m) {
    m.setParallel(parallel);
    return m;
  }

  XsltModule xslt(String style, boolean par, File dest, Map<String, String> params) {
    final XsltModule m = new XsltModule();
    m.setStyle(new StreamSource(dita.resolve("plugins/" + style).toFile()));
    m.setDestinationDir(dest != null ? dest : temp);
    m.setParallel(par && parallel);
    params.forEach(m::setParam);
    return m;
  }

  static boolean fmt(FileInfo f, String format) {
    return format.equals(f.format != null ? f.format : "dita");
  }

  // --- the pipeline

  void run(File map, File ditaval) throws Exception {
    final Predicate<FileInfo> inputMaps = f -> fmt(f, "ditamap") && (f.isInput || f.isInputResource);
    final Predicate<FileInfo> topics = f -> fmt(f, "dita");
    final Predicate<FileInfo> normalTopics = f -> fmt(f, "dita") && !f.isResourceOnly;
    final String base = "org.dita.base/xsl/preprocess/";
    final String style = dita.resolve("plugins/" + base).toString() + "/";
    final String merged = new File(temp, "ditaot.generated.ditaval").toString();
    final Object[] reader = {
      "inputmap", map, "ditadir", dita, "validate", true, "generatecopyouter", 1, "outercontrol", "warn",
      "outputdir", out, "transtype", "html5", "gramcache", "yes", "setsystemid", "yes",
      "generate-debug-attributes", true, "onlytopicinmap", false, "crawl", "topic",
    };
    final Map<String, String> conref = Map.of(
      "EXPORTFILE", new File(temp, "export.xml").toURI().toString(), "TRANSTYPE", "html5");

    step("ditaval-merge", new MergeDitavalModule(), null, "ditaval", ditaval, "ditadir", dita);
    // preprocess2.maps
    step("map-reader", new org.dita.dost.module.reader.MapReaderModule(), null, reader);
    step("map-mapref", mod("MaprefModule"), inputMaps, "style", style + "mapref.xsl");
    step("map-reader-profile", new ProfileModule(), inputMaps, "ditaval", merged, "transtype", "html5");
    step("map-branch-filter", new org.dita.dost.module.filter.MapBranchFilterModule(), null);
    step("map-keyref", par(mod("KeyrefModule")), inputMaps);
    step("map-keyref", mod("MaprefModule"), inputMaps, "style", style + "mapref.xsl");
    step("map-conrefpush", mod("ConrefPushModule"), inputMaps);
    XsltModule x = xslt(base + "map-conref.xsl", true, null, conref);
    x.setFilenameParam("file-being-processed");
    step("map-conref", x, inputMaps.and(f -> f.hasConref));
    // preprocess2.topics
    step("topic-reader", new org.dita.dost.module.reader.TopicReaderModule(), null, reader);
    step("topic-branch-filter", new org.dita.dost.module.filter.TopicBranchFilterModule(), null);
    x = xslt(base + "conref.xsl", true, null, conref);
    x.setFilenameParam("file-being-processed");
    step("topic-map-conref", x, inputMaps.and(f -> f.hasConref));
    step("topic-keyref", par(mod("KeyrefModule")), topics);
    step("topic-copy-to", new CopyToModule(), null);
    step("topic-conrefpush", mod("ConrefPushModule"), f -> fmt(f, "dita") || fmt(f, "ditamap"));
    x = xslt(base + "conref.xsl", true, null, conref);
    x.setFilenameParam("file-being-processed");
    step("topic-conref", x, f -> f.hasConref && (fmt(f, "dita") || fmt(f, "ditamap")));
    final XmlFilterModule sax = new XmlFilterModule();
    sax.setParallel(parallel);
    sax.setProcessingPipe(List.of(
      new XmlFilterModule.FilterPair(TopicFragmentFilter.class, topics, Map.of("attributes", "href")),
      new XmlFilterModule.FilterPair(NormalizeTableFilter.class, topics, Map.of("processing-mode", "lax")),
      new XmlFilterModule.FilterPair(NormalizeSimpleTableFilter.class, topics, Map.of()),
      new XmlFilterModule.FilterPair(CoderefResolver.class, topics, Map.of("processing-mode", "lax")),
      new XmlFilterModule.FilterPair(NormalizeCodeblock.class, topics, Map.of())));
    step("preprocess2.topic-fragment", sax, topics);
    step("topic-chunk", new ChunkModule(), null, "transtype", "html5");
    step("topic-chunk", new org.dita.dost.chunk.ChunkModule(), null);
    step("topic-move-meta-entries", mod("MoveMetaModule"), null, "style", style + "mappull.xsl",
      "conserve-memory", false, "message", "Move metadata entries.");
    step("topic-maplink", mod("MoveLinksModule"), null, "style", style + "maplink.xsl", "include.rellinks", RELLINKS);
    step("topic-topicpull", xslt(base + "topicpull.xsl", true, null,
      Map.of("ONLYTOPICINMAP", "false", "defaultLanguage", "en")), normalTopics);
    step("map-clean-map", xslt(base + "clean-map.xsl", false, null, Map.of()), f -> fmt(f, "ditamap"));
    step("clean-preprocess", par(new CleanPreprocessModule()), null, "use-result-filename", true);
    long t = System.nanoTime();
    copyResources();
    times.put("copy-files2", (System.nanoTime() - t) / 1e6);
    // html5
    step("html5.image-metadata", par(mod("ImageMetadataModule")), null, "outputdir", out);
    final FileInfo in = job.getFileInfo(f -> f.isInput).iterator().next();
    final Map<String, String> html = Map.ofEntries(
      entry("FILTERFILE", new File(merged).toURI().toString()), entry("CSSPATH", ""), entry("OUTEXT", ".html"));
    final Map<String, String> topic = new HashMap<>(html);
    topic.putAll(Map.of("include.rellinks", RELLINKS, "BASEDIR", dita.toString(), "OUTPUTDIR", out.toString(),
      "defaultLanguage", "en", "nav-toc", "none", "input.map.url", job.tempDirURI.resolve(in.uri).toString()));
    x = xslt("org.dita.html5/xsl/dita2html5.xsl", true, out, topic);
    x.setFilenameParam("FILENAME");
    x.setFiledirParam("FILEDIR");
    x.setExtension(".html");
    x.setMapper(mapper(s -> FilenameUtils.removeExtension(resultPath(s)) + ".html"));
    step("html5.topics.common.inner", x, normalTopics);
    x = xslt("org.dita.html5/xsl/map2html5-cover.xsl", false, out, html);
    x.setMapper(mapper(s -> "index.html"));
    step("html5.map.toc", x, f -> f.isInput && fmt(f, "ditamap"));
    try (Stream<Path> css = Files.list(dita.resolve("plugins/org.dita.html5/css"))) {
      for (Path p : (Iterable<Path>) css.filter(p -> p.toString().endsWith(".css"))::iterator) copy(p, p.getFileName().toString());
    }
  }

  /** copy-image2 + copy-html2: everything that is not DITA source goes to the output as is. */
  void copyResources() throws IOException {
    final Set<String> skip = Set.of("dita", "ditamap", "ditaval", "coderef");
    for (FileInfo f : job.getFileInfo(f -> !skip.contains(f.format != null ? f.format : "dita"))) {
      if (f.src == null || !"file".equals(f.src.getScheme())) continue;
      final Path src = Paths.get(f.src);
      if (Files.isRegularFile(src)) copy(src, resultPath(f.uri.toString()));
    }
  }

  void copy(Path src, String rel) throws IOException {
    final Path dst = out.toPath().resolve(rel);
    Files.createDirectories(dst.getParent());
    Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING);
  }

  /** What Ant's JobMapper computes: the result path relative to the input directory. */
  String resultPath(String temp) {
    final URI uri = URLUtils.toURI(temp);
    FileInfo f = job.getFileInfo(uri);
    if (f == null) f = job.getFileInfo(job.getInputDir().resolve(uri));
    return f.result == null ? temp : URLUtils.toFile(job.getInputDir().relativize(f.result)).getPath();
  }

  static FileNameMapper mapper(java.util.function.UnaryOperator<String> fn) {
    return new FileNameMapper() {
      @Override public void setFrom(String s) {}
      @Override public void setTo(String s) {}
      @Override public String[] mapFileName(String s) { return new String[] { fn.apply(s) }; }
    };
  }
}
