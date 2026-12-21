#!/bin/sh
# Installs the TVM Devices page into /opt/soclab. Backs up the six files it replaces first.
set -e
cd "$(dirname "$0")"
D=/opt/soclab; B=/root/soclab-backup-before-tvm-$(date +%Y%m%d-%H%M%S)
mkdir -p "$B/src" "$B/public"
for f in parse ingest view api; do cp "$D/src/$f.js" "$B/src/"; done
cp "$D/public/app.js" "$B/public/"
echo "Backup in $B"
cp src/tvm.js src/parse.js src/ingest.js src/view.js src/api.js "$D/src/"
cp public/app.js "$D/public/"
cp test/tvm.test.js "$D/test/" 2>/dev/null || true
cd "$D" && node --check src/tvm.js && node --check src/parse.js && node --check src/ingest.js && node --check src/view.js && node --check src/api.js && node --check public/app.js
systemctl restart soclab
sleep 2
systemctl is-active soclab
echo "Rollback: cp $B/src/*.js $D/src/ && cp $B/public/app.js $D/public/ && rm $D/src/tvm.js && systemctl restart soclab"
