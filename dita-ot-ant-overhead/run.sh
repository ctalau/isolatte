#!/bin/bash
# Usage: WORK=dir run.sh <label> [extra dita args...]   One timed build; appends to $WORK/runs.tsv
# Runs the same JVM command line as bin/dita, with TimedMain in place of Main.
# Env: TMPROOT (temp dir root, default $WORK/t), HEAP (default 8g), JOPTS (extra JVM opts),
#      KEEP=1 keeps the temp dir, MAIN (entry point), CPFIRST (classpath prefix for patched classes)
set -u
: "${WORK:?}"; L=$1; shift
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS
D=$WORK/dl/dita-ot-4.4.2; U=$WORK/userguide/DITA
T=${TMPROOT:-$WORK/t}/$L; O=$WORK/o/$L; R=$WORK/r; mkdir -p "$R" "$(dirname "$T")"; rm -rf "$T" "$O"
CLASSPATH=; DITA_HOME=$D; . "$D/config/env.sh"
CP=${CPFIRST:+$CPFIRST:}$WORK/cls:$D/config:$(ls "$D"/lib/*.jar | tr '\n' ':')$CLASSPATH
TIMEFORMAT='%R %U %S'
{ time java -Djava.awt.headless=true -Dcli.log-format=fancy -Dcli.color=false -Xmx${HEAP:-8g} \
  -Dtasktimer.out="$R/$L" ${JOPTS:-} -cp "$CP" -Dant.home="$D" -Ddita.dir="$D" -Dant.library.dir="$D/lib" \
  org.apache.tools.ant.launch.Launcher -buildfile "$D/build.xml" -main "${MAIN:-TimedMain}" \
  -i "$U/UserManual.ditamap" -f html5 --filter="$U/ditaval/editor-sa.ditaval" -o "$O" -t "$T" \
  --clean.temp=$([ "${KEEP:-}" ] && echo no || echo yes) "$@" > "$R/$L.log" 2>&1; rc=$?; } 2> "$R/$L.time"
printf '%s\t%s\trc=%s\thtml=%s\terr=%s\n' "$L" "$(tail -1 "$R/$L.time" | tr ' ' '\t')" $rc \
  "$(find "$O" -name '*.html' 2>/dev/null | wc -l)" "$(grep -c '^Error' "$R/$L.log")" | tee -a "$WORK/runs.tsv"
