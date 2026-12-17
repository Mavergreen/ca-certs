# platform: host-agnostic
#   usage: . trust-cases/lib.sh
#          tc_openssl   prints the path of an OpenSSL 3 CLI: $OPENSSL, else `openssl` on PATH when it says
#                       "OpenSSL 3", else /usr/local/mavergreen/openssl35/bin/openssl; none, a message
#                       naming all three on stderr and status 1
#          tc_tbs DER   writes the tbsCertificate of the certificate in DER to stdout, as its bytes
#                       hold it (header included): what format 2's tbs-sha256 hashes
#          tc_get CASEFILE KEY   prints each value of KEY in CASEFILE, one per line, in file order;
#                                nothing when KEY is absent. Comment lines (#) are skipped.
#          tc_path CASEDIR REF   prints the file a case's REF names: certs/... from the table's root
#                                (CASEDIR/../..), anything else from CASEDIR
#          tc_check_case DIR     the case in DIR is well-formed for its table (compiler/ or consumer/,
#                                from DIR's parent): status 0, or "<DIR>: <problem>" and status 1
#          tc_check_settings SETTINGS   the entry= settings field is [] or ;-separated dicts of
#                                       comma-separated key:value: status 0, or "bad setting ..." and 1

tc_openssl() {
  if [ -n "${OPENSSL:-}" ]; then
    case "$("$OPENSSL" version 2> /dev/null)" in "OpenSSL 3"*) echo "$OPENSSL"; return 0 ;; esac
  fi
  case "$(openssl version 2> /dev/null)" in "OpenSSL 3"*) command -v openssl; return 0 ;; esac
  m=/usr/local/mavergreen/openssl35/bin/openssl
  case "$("$m" version 2> /dev/null)" in "OpenSSL 3"*) echo "$m"; return 0 ;; esac
  echo "no OpenSSL 3: looked at \$OPENSSL (${OPENSSL:-unset}), openssl on PATH, and $m" >&2
  return 1
}

tc_tbs() {
  _l="$("$(tc_openssl)" asn1parse -inform DER -in "$1" 2> /dev/null | sed -n 2p)"
  _o="$(echo "${_l%%:*}" | tr -d ' ')"
  _h="$(echo "$_l" | sed -n 's/.*d=1 *hl= *\([0-9]*\) *l= *\([0-9]*\) *cons: *SEQUENCE.*/\1 \2/p')"
  [ -n "$_o" ] && [ -n "$_h" ] || return 1
  dd if="$1" bs=1 skip="$_o" count=$((${_h% *} + ${_h#* })) 2> /dev/null
}

tc_get() {
  sed -n -e '/^#/d' -e "s/^$2=//p" "$1"
}

tc_path() {
  case "$2" in certs/*) echo "$1/../../$2" ;; *) echo "$1/$2" ;; esac
}

tc_check_case() {
  _d="$1"; _f="$1/case"; _t="$(basename "$(dirname "$1")")"
  _bad() { echo "$_d: $1"; return 1; }
  [ -f "$_f" ] || { _bad "no case file"; return 1; }
  if LC_ALL=C grep -q "$(printf '\r')" "$_f"; then _bad "carriage return in case"; return 1; fi
  case "$(sed -n 1p "$_f")" in desc=?*) ;; *) _bad "first line is not desc="; return 1 ;; esac
  case "$_t" in
    compiler)
      _known="desc entry domain-fails bundle distrust blocked uid user-plist user-cert admin-plist admin-cert system-plist system-cert expect-exit expect-output expect-keychain-anchors expect-bundle-anchors expect-deny expect-stderr"
      _need="bundle expect-output expect-keychain-anchors expect-bundle-anchors expect-deny expect-stderr" ;;
    consumer)
      _known="desc expect reason expect-stderr unreadable"
      _need="expect expect-stderr" ;;
    *) _bad "not in a compiler/ or consumer/ table"; return 1 ;;
  esac
  for _k in $(sed -n -e '/^#/d' -e '/^$/d' -e 's/=.*//p' "$_f"); do
    case " $_known " in *" $_k "*) ;; *) _bad "unknown key $_k"; return 1 ;; esac
  done
  if sed -n -e '/^#/d' -e '/^$/d' -e '/^[a-z-]*=/d' -e p "$_f" | grep -q .; then _bad "a line that is not key=value"; return 1; fi
  for _k in $_need; do
    [ -n "$(tc_get "$_f" "$_k")" ] || { _bad "no $_k="; return 1; }
  done
  _ref() { [ -e "$(tc_path "$_d" "$1")" ] || { _bad "no file $1"; return 1; }; }
  case "$_t" in
    compiler)
      while read -r _dom _cert _set; do
        [ -n "$_dom" ] || continue
        case "$_dom" in user|admin|system) ;; *) _bad "entry with bad domain $_dom"; return 1 ;; esac
        case "$_cert" in
          missing:*) echo "${_cert#missing:}" | grep -qE '^[0-9a-f]{40}$' || { _bad "entry with bad missing: sha1"; return 1; } ;;
          unparseable:*) _ref "${_cert#unparseable:}" || { return 1; } ;;
          *) _ref "$_cert" || { return 1; } ;;
        esac
        _r="$(tc_check_settings "$_set")" || { _bad "entry with $_r"; return 1; }
      done << EOF
$(tc_get "$_f" entry)
EOF
      for _v in $(tc_get "$_f" domain-fails); do
        case "$_v" in user|admin|system) ;; *) _bad "bad domain-fails $_v"; return 1 ;; esac
      done
      _b="$(tc_get "$_f" bundle)"
      case "$_b" in missing|unreadable|malformed) ;; *) _ref "$_b" || return 1 ;; esac
      for _k in distrust blocked user-plist user-cert admin-plist admin-cert system-plist system-cert; do
        for _v in $(tc_get "$_f" "$_k"); do _ref "$_v" || return 1; done
      done
      if [ -n "$(tc_get "$_f" user-plist)$(tc_get "$_f" user-cert)" ] && [ -z "$(tc_get "$_f" uid)" ]; then
        _bad "user-plist= or user-cert= without uid="; return 1
      fi
      case "$(tc_get "$_f" expect-output)" in system|uid|none) ;; *) _bad "bad expect-output"; return 1 ;; esac
      case "$(tc_get "$_f" expect-exit)" in ""|0|nonzero) ;; *) _bad "bad expect-exit"; return 1 ;; esac
      if [ "$(tc_get "$_f" expect-exit)" = nonzero ] && [ "$(tc_get "$_f" expect-output)" != none ]; then
        _bad "expect-exit=nonzero without expect-output=none"; return 1
      fi
      for _k in expect-keychain-anchors expect-bundle-anchors; do
        _v="$(tc_get "$_f" "$_k")"
        [ "$_v" = none ] || ! echo "$_v" | tr ' ' '\n' | grep -qvE '^[0-9a-f]{64}$' || { _bad "bad $_k (want sha256 values or none)"; return 1; }
      done
      _v="$(tc_get "$_f" expect-deny)"
      [ "$_v" = none ] || ! echo "$_v" | LC_ALL=C grep -qvE '^(host [a-z0-9._-]{0,252}[a-z0-9_-] )?(sha256 [0-9a-f]{64}|sha1 [0-9a-f]{40}|tbs-sha256 [0-9a-f]{64})$' || { _bad "bad expect-deny line"; return 1; }
      ;;
    consumer)
      [ -d "$_d/outputs" ] || { _bad "no outputs/"; return 1; }
      [ -f "$_d/chain.pem" ] || { _bad "no chain.pem"; return 1; }
      case "$(tc_get "$_f" unreadable)" in ""|outputs) ;; *) _bad "unreadable= other than outputs"; return 1 ;; esac
      case "$(tc_get "$_f" expect)" in
        accept) [ -z "$(tc_get "$_f" reason)" ] || { _bad "expect=accept with a reason="; return 1; } ;;
        refuse)
          case "$(tc_get "$_f" reason)" in
            untrusted|denied|store-broken) ;;
            "") _bad "expect=refuse with no reason="; return 1 ;;
            *) _bad "bad reason"; return 1 ;;
          esac ;;
        *) _bad "bad expect"; return 1 ;;
      esac ;;
  esac
  case "$(tc_get "$_f" expect-stderr)" in empty|contains:?*) ;; *) _bad "bad expect-stderr"; return 1 ;; esac
  for _k in desc expect expect-stderr expect-exit expect-output expect-keychain-anchors expect-bundle-anchors bundle uid user-plist admin-plist system-plist unreadable; do
    [ "$(tc_get "$_f" "$_k" | wc -l)" -le 1 ] || { _bad "$_k= given twice"; return 1; }
  done
  return 0
}

tc_check_settings() {
  [ "$1" = "[]" ] && return 0
  [ -n "$1" ] || { echo "bad setting (empty)"; return 1; }
  for _dict in $(echo "$1" | tr ';' ' '); do
    for _kv in $(echo "$_dict" | tr ',' ' '); do
      case "$_kv" in
        result:TrustRoot|result:TrustAsRoot|result:Deny|result:Unspecified|result:bogus) ;;
        policy:ssl|policy:other) ;;
        policystring:?*|application:?*) ;;
        keyusage:[0-9]*|allowederror:[0-9]*|allowederror:-[0-9]*) ;;
        *) echo "bad setting $_kv"; return 1 ;;
      esac
    done
  done
  return 0
}
