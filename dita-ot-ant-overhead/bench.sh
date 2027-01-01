#!/bin/bash
# Interleaved rounds of every configuration, one at a time; then a one-topic map. Results: $WORK/runs.tsv, $WORK/mini.tsv
# Classes: $WORK/p_job = index patch only, $WORK/p_all = all of dita-ot.patch (see README).
: "${WORK:?}"; N=${N:-3}; P=$WORK/p_all; PGC=-XX:+UseParallelGC
for i in $(seq "$N"); do
  ./run.sh ant.$i
  ./run-direct.sh direct.$i
  JOPTS=$PGC ./run.sh ant-pgc.$i
  CPFIRST=$WORK/p_job ./run.sh ant-index.$i
  CPFIRST=$P ./run.sh ant-index-mem.$i --store-type=memory
  CPFIRST=$P JOPTS=$PGC ./run.sh ant-all.$i --store-type=memory --parallel=true
  CPFIRST=$P JOPTS="$PGC -Dstore=memory -Dparallel=true" ./run-direct.sh direct-all.$i
done
for L in $(awk -F'\t' '$1 ~ /\.[0-9]+$/ {print $1}' "$WORK/runs.tsv"); do python3 compare.py "$WORK/o/ant.1" "$WORK/o/$L"; done > "$WORK/compare.txt"
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS; D=$WORK/dl/dita-ot-4.4.2; M="$WORK/mini/m.ditamap"; V=$WORK/userguide/DITA/ditaval/editor-sa.ditaval
CLASSPATH=; DITA_HOME=$D; . "$D/config/env.sh"; CP=$WORK/cls:$D/config:$(ls "$D"/lib/*.jar | tr '\n' ':')$CLASSPATH
TIMEFORMAT=%R; : > "$WORK/mini.tsv"
for i in $(seq 8); do
  for k in ant direct; do rm -rf "$WORK/o/m" "$WORK/t/m"
    if [ $k = ant ]; then c=("$D/bin/dita" -i "$M" -f html5 --filter="$V" -o "$WORK/o/m" -t "$WORK/t/m"); CLASSPATH=
    else c=(java -cp "$CP" -Ddita.dir="$D" DirectHtml5 "$M" "$V" "$WORK/o/m" "$WORK/t/m"); fi
    t=$( { time "${c[@]}" >/dev/null 2>&1; } 2>&1 ); printf '%s\t%s\n' $k "$t" >> "$WORK/mini.tsv"
  done
done
"$D/bin/dita" -i "$M" -f html5 --filter="$V" -o "$WORK/o/m" -t "$WORK/t/m" --repeat=12 2>&1 | grep -iE '[0-9]+ ?ms' > "$WORK/mini-repeat.txt"
echo finished > "$WORK/bench.done"
