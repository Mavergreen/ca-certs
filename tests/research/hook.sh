#!/bin/sh
# Run all builds for this target. Port 0 selects DER verification only.
set -eu
case "$(uname -sm)" in
    "Darwin x86_64") target=darwin-amd64; os=$(sw_vers -buildVersion);;
    "Darwin arm64") target=darwin-arm64; os=$(sw_vers -buildVersion);;
    "Linux x86_64") target=linux-amd64; os=$(uname -r);;
    *) exit 2;;
esac
export GO_PROBE_TARGET=$os-$target
count=0
for bin in "${GOBIN_DIR:-gobin}"/*-"$target"; do
    test -f "$bin" || continue
    "$bin" "$1" "$2" "$3" 2>>go-probe.stderr
    count=$((count+1))
done
test "$count" -gt 0
