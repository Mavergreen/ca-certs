#!/bin/sh
# From the directory containing client.go. Arguments GOROOT outdir build-label.
set -eu
export GOROOT="$(cd "$1" && pwd -P)" CGO_ENABLED=0 GOTOOLCHAIN=local GOENV=off
mkdir -p "$2"
out=$(cd "$2" && pwd -P)
label=$3
go=$GOROOT/bin/go
"$go" version
dir=$(mktemp -d)
dir=$(cd "$dir" && pwd -P)
src=$GOROOT/src/crypto/internal/mavergreentrust/current_darwin.go
if [ -f "$src" ]; then
    shasum -a 256 "$src" "${src%/*}/current_other.go" "$GOROOT/src/crypto/x509/root_compiledtrust.go" "$GOROOT/src/crypto/x509/root_legacysectrust_darwin_test.go"
    sed 's/^var current = newCurrent()$/func current() *Store { return missing }/' "$src" >"$dir/current_darwin.go"
    grep -F 'func current() *Store { return missing }' "$dir/current_darwin.go"
    printf '{"Replace":{"%s":"%s"}}\n' "$src" "$dir/current_darwin.go" >"$dir/apple.json"
    modes="release apple"
    if [ -n "${GO_TRIAL_STORE:-}" ]; then
        sed "s|root := TrustRoot|root := \"$GO_TRIAL_STORE\"|" "$src" >"$dir/trial.go"
        printf '{"Replace":{"%s":"%s"}}\n' "$src" "$dir/trial.go" >"$dir/trial.json"
        modes="$modes trial"
    fi
else
    test "${UPSTREAM:-}" = yes || exit 1
    modes=upstream
fi
for target in linux-amd64 darwin-amd64 darwin-arm64; do
    export GOOS=${target%-*} GOARCH=${target#*-}
    for mode in $modes; do
        set --
        case $mode in
            apple|trial)
                [ "$GOOS" = darwin ] || continue
                set -- "-overlay=$dir/$mode.json" ;;
        esac
        bin=$out/$label-$mode-$target
        echo "CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH $go build $* -o $bin client.go"
        "$go" build "$@" -o "$bin" client.go
        shasum -a 256 "$bin"
    done
done
