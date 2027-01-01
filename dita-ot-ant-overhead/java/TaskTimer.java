import java.io.*;
import java.util.*;
import org.apache.tools.ant.*;

/** Ant listener: per-task self wall time and count, written as TSV to -Dtasktimer.out at build end. */
public class TaskTimer implements BuildListener {
  private static int builds;
  private static final class Frame { String key; long start, child; }
  private final Deque<Frame> stack = new ArrayDeque<>();
  private final Map<String, long[]> agg = new LinkedHashMap<>();

  @Override public synchronized void taskStarted(BuildEvent e) {
    Frame f = new Frame();
    Task t = e.getTask();
    Target tg = t.getOwningTarget();
    f.key = (tg == null ? "" : tg.getName()) + "\t" + t.getTaskName();
    f.start = System.nanoTime();
    stack.push(f);
  }
  @Override public synchronized void taskFinished(BuildEvent e) {
    Frame f = stack.pop();
    long total = System.nanoTime() - f.start;
    if (!stack.isEmpty()) stack.peek().child += total;
    long[] a = agg.computeIfAbsent(f.key, k -> new long[2]);
    a[0] += total - f.child;
    a[1]++;
  }
  @Override public void buildFinished(BuildEvent e) {
    long vm = java.lang.management.ManagementFactory.getRuntimeMXBean().getStartTime();
    try (PrintWriter w = new PrintWriter(new FileWriter(System.getProperty("tasktimer.out", "tasktimer") + "." + ++builds + ".tsv"))) {
      agg.forEach((k, v) -> w.printf("%s\t%.1f\t%d%n", k, v[0] / 1e6, v[1]));
      w.printf("_jvm\tstart-to-finish\t%d\t1%n", System.currentTimeMillis() - vm);
    } catch (IOException x) { throw new UncheckedIOException(x); }
  }
  @Override public void buildStarted(BuildEvent e) {}
  @Override public void targetStarted(BuildEvent e) {}
  @Override public void targetFinished(BuildEvent e) {}
  @Override public void messageLogged(BuildEvent e) {}
}
