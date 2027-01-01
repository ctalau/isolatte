import org.apache.tools.ant.Project;

/** DITA-OT's own CLI entry point plus TaskTimer (the stock -listener option NPEs in 4.4.2). */
public class TimedMain extends org.dita.dost.invoker.Main {
  @Override protected void addBuildListeners(Project p) {
    super.addBuildListeners(p);
    p.addBuildListener(new TaskTimer());
  }
}
