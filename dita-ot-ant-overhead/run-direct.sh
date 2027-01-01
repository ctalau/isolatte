#!/bin/bash
# Usage: WORK=dir run-direct.sh <label>   Same build as run.sh, through DirectHtml5 (no Ant engine). Env as in run.sh.
set -u
: "${WORK:?}"; L=$1
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS
D=$WORK/dl/dita-ot-4.4.2; U=$WORK/userguide/DITA
T=${TMPROOT:-$WORK/t}/$L; O=$WORK/o/$L; R=$WORK/r; mkdir -p "$R" "$(dirname "$T")"; rm -rf "$T" "$O"
CLASSPATH=; DITA_HOME=$D; . "$D/config/env.sh"
CP=${CPFIRST:+$CPFIRST:}$WORK/cls:$D/config:$(ls "$D"/lib/*.jar | tr '\n' ':')$CLASSPATH
TIMEFORMAT='%R %U %S'
{ time java -Djava.awt.headless=true -Xmx${HEAP:-8g} -Dtasktimer.out="$R/$L" ${JOPTS:-} -cp "$CP" -Ddita.dir="$D" \
  DirectHtml5 "$U/UserManual.ditamap" "$U/ditaval/editor-sa.ditaval" "$O" "$T" > "$R/$L.log" 2>&1; rc=$?; } 2> "$R/$L.time"
rm -rf "$T"
printf '%s\t%s\trc=%s\thtml=%s\terr=%s\n' "$L" "$(tail -1 "$R/$L.time" | tr ' ' '\t')" $rc \
  "$(find "$O" -name '*.html' 2>/dev/null | wc -l)" "$(grep -c DOTX031E "$R/$L.log")" | tee -a "$WORK/runs.tsv"
