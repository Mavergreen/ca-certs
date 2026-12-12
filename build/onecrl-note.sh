#!/bin/sh
# platform: host-agnostic
#   usage: onecrl-note.sh ADDED REMOVED
#          Prints the one release-note sentence for a OneCRL update that blocks ADDED more intermediates
#          and stops blocking REMOVED, for release-notes/next/changes/. Exits 2 on bad usage.
# spec: .github/workflows/onecrl.yml generate, tests/onecrl.sh -- every change to blocked/ ships in a
#       release, and a release needs a note, so the bot writes its own from the counts it commits.
set -eu
usage() { echo "usage: onecrl-note.sh ADDED REMOVED" >&2; exit 2; }
[ $# -eq 2 ] || usage
case "$1$2" in *[!0-9]*|'') usage ;; esac
a=$(($1)) r=$(($2))
if [ "$a" -eq 1 ]; then add="1 more intermediate certificate Mozilla has revoked is now blocked"
else add="$a more intermediate certificates Mozilla has revoked are now blocked"; fi
if [ "$r" -eq 1 ]; then rem="1 that has expired or that Mozilla dropped is no longer blocked"
else rem="$r that have expired or that Mozilla dropped are no longer blocked"; fi
if [ "$a" -gt 0 ] && [ "$r" -gt 0 ]; then echo "$add, and $rem."
elif [ "$a" -gt 0 ]; then echo "$add."
elif [ "$r" -gt 0 ]; then
  if [ "$r" -eq 1 ]; then echo "1 blocked intermediate certificate that has expired or that Mozilla dropped is no longer blocked."
  else echo "$r blocked intermediate certificates that have expired or that Mozilla dropped are no longer blocked."; fi
else echo "The list of intermediate certificates Mozilla has revoked is updated."
fi
