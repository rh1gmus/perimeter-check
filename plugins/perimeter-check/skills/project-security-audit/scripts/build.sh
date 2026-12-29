#!/usr/bin/env bash
# Rebuilds the engine for both processors and records the hashes that psaudit.sh enforces.
# The same Go version gives byte-identical files, so anyone can check a published binary against this source.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bin
( cd src && go vet . && go test . )
for a in amd64 arm64; do
  ( cd src && CGO_ENABLED=0 GOOS=linux GOARCH=$a GOFLAGS= go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "../bin/psaudit-linux-$a" . )
done
( cd bin && sha256sum psaudit-linux-amd64 psaudit-linux-arm64 ) > scripts/SHA256SUMS
go env GOVERSION | sed 's/^go//' > scripts/GO_VERSION
cat scripts/SHA256SUMS
