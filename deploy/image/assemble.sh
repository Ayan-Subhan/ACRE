#!/usr/bin/env bash
# Assemble the container image's build context in $1: the Dockerfile and the parts of the
# repository the live server needs. The client must already be built
# (acre/web/client/dist). Run from the repository root.
set -euo pipefail
OUT=${1:?usage: deploy/image/assemble.sh <out dir>}
[ -f acre/web/client/dist/index.html ] || { echo "build the client first (acre/web/client: npm run build)" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/acre/web/client" "$OUT/acre/artifacts"
cp deploy/image/Dockerfile "$OUT/"
cp -r acre/src acre/scripts acre/config "$OUT/acre/"
cp -r acre/artifacts/reports "$OUT/acre/artifacts/"
mkdir -p "$OUT/acre/web"
cp -r acre/web/server acre/web/__init__.py acre/web/requirements-models.txt acre/web/requirements-server.txt "$OUT/acre/web/"
cp -r acre/web/client/dist "$OUT/acre/web/client/"
find "$OUT" -name __pycache__ -prune -exec rm -rf {} +
echo "Image context in $OUT: $(find "$OUT" -type f | wc -l) files, $(du -sh "$OUT" | cut -f1)"
