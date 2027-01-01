# isolatte

Security and sandboxing experiments for running untrusted code with granular isolation controls. Each folder represents a distinct approach or research area.

## Sandboxing experiments

- **teavm-node-saxon** — TeaVM compiles Saxon-HE and Xerces to JavaScript for in-memory XSLT execution in Node, with explicit platform adaptations and JVM comparisons
- **teavm-classlib-jvm** — runs HotSpot with TeaVM's `java.io` in place of OpenJDK's, backed by a read-only file system scoped to one folder; Xerces XIncludes inside the folder resolve, escapes via `..`, absolute URIs and symlinks fail

- **bwrap-seccomp** — hermetic bubblewrap sandbox hardened with a custom seccomp-BPF syscall filter
- **nsjail-dita** — wraps DITA-OT processing in an nsjail jail with namespace isolation, chroot, capability drops, CPU pinning, and a loopback-only HTTP server
- **dita-ot-ant-overhead** — inventory of how DITA-OT 4.4.2 uses Ant and an Ant-free HTML5 pipeline benchmarked on the Oxygen user guide: no process is forked and removing Ant saves ~2 s of 52 s (byte-identical output), while an indexed file lookup, a repaired in-memory store and parallel steps give 28 s (1.85x); also finds that stock `store-type=memory` skips DITAVAL filtering
- **smokescreen-proxy** — egress ACL enforcement on a container with no default route using Stripe's Smokescreen proxy over a veth pair
- **iron-proxy** — reimplementation of the smokescreen-proxy experiment using [iron-proxy](https://github.com/ironsh/iron-proxy): MITM/TLS-terminating egress proxy with built-in DNS, default-deny allowlist, and secret injection capability
- **podman-node-v10** — baseline podman script that established the constrained kernel/storage environment all other container experiments built on
- **jenkins-container** — Jenkins CI environment inside a udocker container with isolated git repos and restricted authentication
- **claude-agent-openrouter-ro** — Claude Agent SDK routed through OpenRouter to DeepSeek V4 Flash, testing a Romanian codeblock translation skill

## Formal verification

- [**rattle-json**](rattle-json/) — a [five-lesson tutorial](rattle-json/tutorial/README.md) on building a JSON parser in Anthropic’s Rattle and proving it correct in AnTT

## Security research

- **jgit-vuln-research** — two unauthenticated path-traversal vulnerabilities in JGit's Protocol V2 parser, full I/O usage analysis, and the responsible-disclosure email
- **jgit-security** — additional JGit security analysis including bare repo escape
- **openjdk-analysis** — security-focused audit of the OpenJDK `java.lang` module covering native methods, Unsafe usage, reflection bypass, and process execution risks
- **jvm-sandbox-analysis** — broader JVM and DITA-OT third-party dependency analysis

## Networking

- **podman-container-networking** — podman container networking experiments, test results, and reproduction instructions
