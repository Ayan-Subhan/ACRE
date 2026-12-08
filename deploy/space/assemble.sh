#!/usr/bin/env bash
# Assemble the Hugging Face Space's build context in $1: the Dockerfile, the Space README, and the
# parts of the repository the live server needs. The client must already be built
# (acre/web/client/dist). Run from the repository root.
set -euo pipefail
OUT=${1:?usage: deploy/space/assemble.sh <out dir>}
[ -f acre/web/client/dist/index.html ] || { echo "build the client first (acre/web/client: npm run build)" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/acre/web/client" "$OUT/acre/artifacts"
cp deploy/space/Dockerfile deploy/space/README.md "$OUT/"
cp -r acre/src acre/scripts acre/config "$OUT/acre/"
cp -r acre/artifacts/reports "$OUT/acre/artifacts/"
mkdir -p "$OUT/acre/web"
cp -r acre/web/server acre/web/__init__.py acre/web/requirements-models.txt acre/web/requirements-server.txt "$OUT/acre/web/"
cp -r acre/web/client/dist "$OUT/acre/web/client/"
find "$OUT" -name __pycache__ -prune -exec rm -rf {} +
echo "Space context in $OUT: $(find "$OUT" -type f | wc -l) files, $(du -sh "$OUT" | cut -f1)"
