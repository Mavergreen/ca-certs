#!/bin/sh
# Run from the directory containing fixtures and cprobe.
# Single case: PHASE=unknown PORT=18682 sh clients.sh native darwin/amd64 localhost
# policy.sh hook: sh clients.sh matrix PHASE HOST PORT
set -eu
export LC_ALL=C
case "$1" in
  matrix) phase=$2; host=$3; port=$4
    modes='shipped pem native sni explicit pin'
    case "$phase/$host" in
      unknown/localhost|trusted/localhost)
        modes="$modes bad-pin callback override dane multiple invalid-mode nameless" ;;
      scoped/localhost) modes="$modes conflict" ;;
      alternate/localhost) modes="$modes selected-root selected-alt" ;;
    esac ;;
  *) [ "$2" = darwin/amd64 ] || exit 2
     modes=$1; phase=${PHASE:?}; host=$3; port=${PORT:?} ;;
esac
run=${C_RUN:-${GITHUB_RUN_ID:-trial}}
machine=${C_MACHINE:-mavericks-vm}
target=$(sw_vers -productVersion)-$(sw_vers -buildVersion)-$(uname -m)
ruid=$(id -ru)
euid=$(id -u)
case "$phase" in
    user-deny) domain=user ;;
    unknown) domain=live ;;
    *) domain=admin ;;
esac
for mode in $modes; do
    kind=fresh; protocol=TLSv1.2; ca=default
    case "$mode" in
       pem|explicit|pin|bad-pin|callback) ca=explicit ;;
       selected-*) kind=verify; protocol=offline ;;
    esac
    expected=deny
    case "$phase/$host" in
       unknown/localhost) [ "$ca" != explicit ] || expected=allow ;;
       trusted/localhost|trusted/allowed.test|scoped/allowed.test|scoped/ALLOWED.TEST|scoped/allowed.test.|scoped-absent/allowed.test|application/localhost|trust-as-root/localhost)
           expected=allow ;;
       alternate/localhost) [ "$mode" != selected-alt ] || expected=allow ;;
    esac
    case "$mode" in
       bad-pin|callback|override|dane|multiple|invalid-mode|nameless|conflict) expected=deny ;;
    esac
    rc=0
    result=$("${CPROBE:-./cprobe}" "$mode" "$host" "$port") || rc=$?
    case "$rc/$result" in
       0/allow*|1/deny*|2/error*) ;;
       *) result=$(printf 'error\texit=%s\tNA\tNA' "$rc") ;;
    esac
    [ "$1" != matrix ] || printf 'CROW '
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
       "$run" "$machine" "$target" "$ruid" "$euid" "$domain" "openssl35-$mode" \
       "${C_FORM:-archive}" "$protocol" "$phase" "$host" "$ca" "$kind" "$expected" "$result"
done
