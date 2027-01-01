#!/bin/bash
# Usage: WORK=dir setup.sh   Downloads DITA-OT 4.4.2 (release + sources) and the Oxygen user guide, builds everything.
set -euo pipefail
: "${WORK:?}"; HERE=$(cd "$(dirname "$0")" && pwd); V=4.4.2; GUIDE=fbb948f56348e4ba23fc3b20e9641684984c4751
mkdir -p "$WORK"/{dl,cls,p_job,p_all,mini}; cd "$WORK"; WORK=$PWD
[ -d dl/dita-ot-$V ] || { curl -sSfL -o dl/d.zip https://github.com/dita-ot/dita-ot/releases/download/$V/dita-ot-$V.zip; (cd dl && unzip -q d.zip && rm d.zip); }
[ -d src ] || git -c advice.detachedHead=false clone -q --depth 1 -b $V https://github.com/dita-ot/dita-ot.git src
[ -d userguide ] || { git init -q userguide; git -C userguide fetch -q --depth 1 https://github.com/oxygenxml/userguide.git $GUIDE; git -C userguide -c advice.detachedHead=false checkout -q FETCH_HEAD; }
git -C src diff --quiet && git -C src apply "$HERE/dita-ot.patch"
CP="$WORK/dl/dita-ot-$V/lib/*"
javac -nowarn -cp "$CP" -d cls "$HERE"/java/*.java
(cd src && javac -nowarn -cp "$CP" -d "$WORK/p_all" $(git diff --name-only -- '*.java') && javac -nowarn -cp "$CP" -d "$WORK/p_job" src/main/java/org/dita/dost/util/Job.java)
cat > mini/m.ditamap <<'X'
<!DOCTYPE map PUBLIC "-//OASIS//DTD DITA Map//EN" "map.dtd"><map><title>M</title><topicref href="a.dita"/></map>
X
cat > mini/a.dita <<'X'
<!DOCTYPE topic PUBLIC "-//OASIS//DTD DITA Topic//EN" "topic.dtd"><topic id="a"><title>A</title><body><p id="p">x</p><p conref="#a/p"/></body></topic>
X
echo "ready: $WORK"
