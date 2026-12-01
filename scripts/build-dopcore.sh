#!/usr/bin/env bash
# Builds DopCore.xcframework (mobile/dopcore) for the phone app (dpi-dds).
# gomobile needs golang.org/x/mobile/bind in the module; it pulls newer
# golang.org/x/* too, so this adds it only for the build and puts go.mod
# and go.sum back afterwards — dop's own dependencies don't move.
#
#   scripts/build-dopcore.sh [OUT_DIR]   (default: .build/dopcore; goreleaser --clean wipes dist/)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-.build/dopcore}"
MOBILE_VERSION="${MOBILE_VERSION:-v0.0.0-20261117202452-47699113848a}"
export PATH="$(go env GOPATH)/bin:$PATH"
command -v gomobile >/dev/null || go install "golang.org/x/mobile/cmd/gomobile@$MOBILE_VERSION"
command -v gobind >/dev/null || go install "golang.org/x/mobile/cmd/gobind@$MOBILE_VERSION"
# Before go get touches go.mod, or every build reads as -dirty.
VERSION="$(git describe --tags --always --dirty)"
COMMIT="$(git rev-parse --short HEAD)"
BK=$(mktemp -d)
cp go.mod go.sum "$BK/"
trap 'cp "$BK/go.mod" "$BK/go.sum" . ; rm -rf "$BK"' EXIT
go get "golang.org/x/mobile/bind@$MOBILE_VERSION" >/dev/null 2>&1
mkdir -p "$OUT"
rm -rf "$OUT/DopCore.xcframework"
gomobile bind -target ios -iosversion 17.0 -trimpath \
	-ldflags "-s -w -X github.com/fray/dop/internal/version.Version=$VERSION -X github.com/fray/dop/internal/version.Commit=$COMMIT" \
	-o "$OUT/DopCore.xcframework" ./mobile/dopcore
echo "built $OUT/DopCore.xcframework ($VERSION)"
