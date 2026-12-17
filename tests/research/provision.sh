#!/bin/sh
set -eu
case ${1:-} in stock|aqua|current|both-orders|separate|check-control) ;; *) exit 2;; esac
cd "$(dirname "$0")"
exec /usr/bin/python -Eu provision/guest.py "$1"
