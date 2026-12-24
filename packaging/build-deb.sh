#!/bin/sh
# Builds the .deb for one architecture.
#
# Usage: packaging/build-deb.sh VERSION ARCH OUTDIR
#   VERSION  the release version without the leading v, for example 0.1.0
#   ARCH     a Debian architecture: amd64 or arm64
#   OUTDIR   where the .deb is written
set -eu

version=$1
arch=$2
outdir=$3

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

case "$arch" in
    amd64) goarch=amd64 ;;
    arm64) goarch=arm64 ;;
    *) echo "unsupported architecture: $arch" >&2; exit 2 ;;
esac

mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
    go build -trimpath -ldflags "-s -w -X main.version=$version" \
    -o build/ssh-break-glass-agent .
gzip -9n -c packaging/man/ssh-break-glass-agent.1 > build/ssh-break-glass-agent.1.gz
gzip -9n -c packaging/changelog.Debian > build/changelog.gz

# nfpm reads the paths in packaging/nfpm.yaml relative to the repository root.
mkdir -p "$outdir"
ARCH="$arch" VERSION="$version" \
    nfpm package --packager deb --config packaging/nfpm.yaml --target "$outdir"
