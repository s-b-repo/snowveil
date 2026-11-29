#!/bin/sh
#
# Build Snowveil's Snowflake client from snowflake/ (the hardened fork of the
# Tor Project's Snowflake). Requires Go; see snowflake/go.mod for the version.
#
# Output: build/pt/snowflake-client (snowflake-client.exe on Windows).
# Copy it into a folder named "pt" in the Snowveil installation directory, the
# one that contains lib/ (for example ~/snowveil/pt or /usr/share/i2p/pt). The
# router finds it there and prefers it to any other Snowflake client.
#
# Cross-compile with the usual Go variables, for example:
#   GOOS=windows GOARCH=amd64 installer/pt/build-snowflake-client.sh
#
set -e
root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/build/pt"
mkdir -p "$out"
ext=""
if [ "$(go env GOOS)" = "windows" ]; then
    ext=".exe"
fi
cd "$root/snowflake"
# No cgo: one static binary. -trimpath keeps local paths out of it.
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$out/snowflake-client$ext" ./client
echo "Built $out/snowflake-client$ext"
