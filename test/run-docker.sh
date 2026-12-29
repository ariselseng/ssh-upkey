#!/bin/sh
# Build the static test binary and run the OCI integration fixture.
# Default engine is docker; use CONTAINER_ENGINE=podman to run with Podman.
set -eu

ENGINE=${CONTAINER_ENGINE:-docker}
GO=${GO:-go}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

case "$(uname -m)" in
  x86_64|amd64) GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  *) echo "unsupported machine: $(uname -m)" >&2; exit 1 ;;
esac

TMP=$(mktemp -d "${TMPDIR:-/tmp}/ssh-upkey-e2e.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

echo "Building static linux/$GOARCH test binary..."
CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" "$GO" build -trimpath -o "$TMP/ssh-upkey" .

echo "Building fixture image with $ENGINE..."
"$ENGINE" build -t ssh-upkey-test -f test/docker/Dockerfile test/docker

MOUNT="$TMP/ssh-upkey:/test/ssh-upkey:ro"
if [ "$(uname -s)" = "Linux" ] && command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
  MOUNT="$MOUNT,Z"
fi

echo "Running integration suite with $ENGINE..."
"$ENGINE" run --rm -v "$MOUNT" ssh-upkey-test /test/run-e2e.sh /test/ssh-upkey
