#!/bin/sh
# platform: host-agnostic
#   usage: sh trust-cases/run-compiler-table.sh [--table DIR] COMPILER [ARGS...]
#          Runs every compiler case (README, "Compiler cases") against COMPILER [ARGS...], called as
#            COMPILER [ARGS...] --entries FILE --bundle PATH --distrust DIR --blocked DIR --out DIR
#                     [--admin-plist FILE --admin-certs DIR] [--system-plist FILE --system-certs DIR] [--uid N [--user-plist FILE --user-certs DIR]]
#          and compares what it writes with the case's five expectations. DIR defaults to this
#          script's own compiler/. Prints "ok <case>" or "not ok <case>: <what differed>" for each,
#          and exits 1 if any case is not ok. Needs an OpenSSL 3 CLI (lib.sh's tc_openssl).
#          bundle=unreadable is a mode-000 file, which root can still read: run it unprivileged.
set -eu
H="$(cd "$(dirname "$0")" && pwd)"
. "$H/lib.sh"
TABLE="$H/compiler"
if [ "${1:-}" = --table ]; then TABLE="$2"; shift 2; fi
[ $# -ge 1 ] || { echo "usage: run-compiler-table.sh [--table DIR] COMPILER [ARGS...]" >&2; exit 2; }
TABLE="$(cd "$TABLE" && pwd)"
OPENSSL="$(tc_openssl)"
W0="$(mktemp -d "${TMPDIR:-/tmp}/run-compiler-table.XXXXXX")"
trap 'chmod -R u+rwx "$W0" 2> /dev/null; rm -rf "$W0"' EXIT

sha256s() {
  [ -s "$1" ] || { echo none; return; }
  rm -f "$W/set".*.pem
  awk -v p="$W/set" '/-----BEGIN CERTIFICATE-----/ { n++; f = p "." n ".pem" }
                     f { print > f }
                     /-----END CERTIFICATE-----/ { close(f); f = "" }' "$1"
  r=""
  for c in "$W"/set.*.pem; do
    [ -f "$c" ] || continue
    "$OPENSSL" x509 -in "$c" -outform DER -out "$W/set.der" 2> /dev/null || { echo unparseable; return; }
    r="$r $("$OPENSSL" dgst -sha256 -r "$W/set.der" | cut -d' ' -f1)"
  done
  r="$(echo $r | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')"
  echo "${r:-none}"
}
sorted() { echo $1 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//'; }

invoke() {
  set -- "$@" --entries "$W/entries" --bundle "$B" --distrust "$W/distrust" --blocked "$W/blocked" --out "$W/out"
  [ -z "$aplist" ] || set -- "$@" --admin-plist "$aplist" --admin-certs "$W/admin-certs"
  [ -z "$splist" ] || set -- "$@" --system-plist "$splist" --system-certs "$W/system-certs"
  if [ -n "$uid" ] && [ -n "$plist" ]; then "$@" --uid "$uid" --user-plist "$plist" --user-certs "$W/user-certs"
  elif [ -n "$uid" ]; then "$@" --uid "$uid"
  else "$@"; fi
}

bad=0
for d in "$TABLE"/*/; do
  d="${d%/}"; f="$d/case"
  name="$(basename "$d")"
  W="$W0/$name"; mkdir -p "$W/distrust" "$W/blocked" "$W/user-certs" "$W/admin-certs" "$W/system-certs" "$W/out"
  why="$(tc_check_case "$d")" || { echo "not ok $name: $why"; bad=1; continue; }
  abs() { p="$(tc_path "$d" "$1")"; echo "$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"; }

  : > "$W/entries"
  tc_get "$f" entry | while read -r dom cert set; do
    case "$cert" in
      missing:*) ;;
      unparseable:*) cert="unparseable:$(abs "${cert#unparseable:}")" ;;
      *) cert="$(abs "$cert")" ;;
    esac
    echo "entry=$dom $cert $set" >> "$W/entries"
  done
  for v in $(tc_get "$f" domain-fails); do echo "domain-fails=$v" >> "$W/entries"; done

  b="$(tc_get "$f" bundle)"
  case "$b" in
    missing) B="$W/absent/cert.pem" ;;
    unreadable) B="$W/unreadable.pem"; cp "$H/certs/r1.pem" "$B"; chmod 000 "$B" ;;
    malformed) B="$W/malformed.pem"; printf -- '-----BEGIN CERTIFICATE-----\nnot base64\n' > "$B" ;;
    *) B="$(abs "$b")" ;;
  esac
  for k in distrust blocked; do
    for v in $(tc_get "$f" "$k"); do cp "$(abs "$v")" "$W/$k/"; done
  done
  uid="$(tc_get "$f" uid)"; plist="$(tc_get "$f" user-plist)"
  if [ -n "$plist" ]; then
    for v in $(tc_get "$f" user-cert); do cp "$(abs "$v")" "$W/user-certs/"; done
    plist="$(abs "$plist")"
  fi
  aplist="$(tc_get "$f" admin-plist)"
  if [ -n "$aplist" ]; then
    for v in $(tc_get "$f" admin-cert); do cp "$(abs "$v")" "$W/admin-certs/"; done
    aplist="$(abs "$aplist")"
  fi
  splist="$(tc_get "$f" system-plist)"
  if [ -n "$splist" ]; then
    for v in $(tc_get "$f" system-cert); do cp "$(abs "$v")" "$W/system-certs/"; done
    splist="$(abs "$splist")"
  fi
  rc=0; invoke "$@" > "$W/stdout" 2> "$W/stderr" || rc=$?

  diffs=""
  add() { diffs="${diffs:+$diffs; }$1"; }
  if [ "$(tc_get "$f" expect-exit)" = nonzero ]; then
    [ "$rc" != 0 ] || add "the compiler exited 0, the case expects nonzero"
  else
    [ "$rc" = 0 ] || add "the compiler exited $rc"
  fi
  case "$(tc_get "$f" expect-output)" in
    system) o="$W/out/system/current" ;;
    uid) o="$W/out/uid/$uid/current" ;;
    none) o="" ;;
  esac
  [ -z "$o" ] || [ -d "$o" ] || add "no output at ${o#$W/out/}"
  for x in "$W"/out/system/current "$W"/out/uid/*/current; do
    if [ -e "$x" ] && [ "$x" != "$o" ]; then add "an output at ${x#$W/out/} the case does not expect"; fi
  done
  if [ -n "$o" ] && [ -d "$o" ]; then
    version=2
    if grep -q '^expect-deny=host ' "$f"; then version=3; fi
    [ "$(cat "$o/format" 2> /dev/null)" = "mavergreen-trust $version" ] || add "expected trust format $version"
    for k in keychain-anchors bundle-anchors; do
      want="$(sorted "$(tc_get "$f" "expect-$k")")"
      if [ -f "$o/$k.pem" ]; then got="$(sha256s "$o/$k.pem")"; else got="(no $k.pem)"; fi
      [ "$want" = "$got" ] || add "$k: want $want, got $got"
    done
    want="$(tc_get "$f" expect-deny)"; [ "$want" != none ] || want=""
    got="$(cat "$o/deny" 2> /dev/null)" || got="(no deny file)"
    [ "$want" = "$got" ] || add "deny: want [$(echo $want)], got [$(echo $got)]"
  fi
  es="$(tc_get "$f" expect-stderr)"
  case "$es" in
    empty) [ ! -s "$W/stderr" ] || add "stderr not empty: $(cat "$W/stderr")" ;;
    contains:*)
      t="$(echo "${es#contains:}" | sed "s|\\\$BUNDLE|$B|")"
      [ "$(awk 'END { print NR }' "$W/stderr")" = 1 ] || add "want one stderr line, got: $(cat "$W/stderr")"
      grep -qF "$t" "$W/stderr" || add "stderr does not contain $t" ;;
  esac
  if [ -z "$diffs" ]; then echo "ok $name"; else echo "not ok $name: $diffs"; bad=1; fi
done
exit "$bad"
