#!/bin/sh
set -eu
test "${1:-}" = native && test "${CA_DISPOSABLE:-0}" = 1 &&
test -f /tmp/ca-keychain-study-guest && test "$(sw_vers -productVersion)" = 10.9.5 &&
test "$(id -u)" != 0 || exit 2
sudo -n true
echo "native os=$(sw_vers -buildVersion) arch=$(uname -m) uid=$(id -ru) euid=$(id -u) console=$(stat -f %u /dev/console) ssh=${SSH_CONNECTION:+yes}"
shasum -a 256 live/listener live/listener.c live/drive.py changes.sh fixtures/leaf.der fixtures/issuer.der fixtures/root.der
work=$(mktemp -d /private/tmp/ca-live.XXXXXX)
right=com.apple.trust-settings.user
sudo -n security authorizationdb read "$right" >"$work/right"
test -s "$work/right"
trap 'sudo -n security authorizationdb write "$right" <"$work/right" || exit 2' EXIT
trap 'exit 2' HUP INT TERM
sudo -n security authorizationdb write "$right" allow
/usr/bin/python -u live/drive.py "$work"
