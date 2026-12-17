#!/bin/sh
set -eu
export LC_ALL=C
verifier=${VERIFY:-./verify}
controls() {
    awk -F '\t' '
      BEGIN { require["unknown localhost"]=1; require["trusted localhost"]=0;
              require["trusted allowed.test"]=0; require["trusted wrong.invalid"]=1 }
      $3=="native" && $2=="caller" && ($1 " " $4) in require {
        key=$1 " " $4
        if (++seen[key]!=1 || NF!=7 || $5 !~ /^[01]$/ || $5!=require[key] ||
            $7 !~ / path=[a-f0-9]+,[a-f0-9]+/ || ($5==0 && $7 !~ / result=[14] /) ||
            ($5==1 && $7 !~ / result=[356] /)) fail=1
      }
      END { for(k in require) if(!seen[k]) fail=1
            if(fail) { print "INVALID native controls"; exit 1 }
            print "PASS native controls" }' "${1:-policy.tsv}"
}
mode=${1:-}
case "$mode" in
 controls) controls "${2:-policy.tsv}"; exit ;;
 readonly) ;;
 matrix)
    test "${CA_DISPOSABLE:-0}" = 1 && test -f /tmp/ca-keychain-study-guest &&
      test "$(sw_vers -productVersion)" = 10.9.5 && test "$(id -u)" != 0 ||
      { echo 'requires disposable 10.9.5 guest'; exit 2; }
    sudo -n true ;;
 *) exit 2 ;;
esac
test -x "$verifier"
test -s fixtures/leaf.der
printf 'phase\tactor\tengine\thost\trc\tinput\toutput\n' >policy.tsv
printf 'phase\tdomain\tcommand\n' >policy-cases.tsv
initiator=$(id -ru)
echo "os=$(sw_vers -buildVersion) arch=$(uname -m) initiator=$initiator euid=$(id -u) console=$(stat -f %u /dev/console) ssh=${SSH_CONNECTION:+yes} store=live networkFetch=false(native)"
shasum -a 256 "$verifier" fixtures/*.der
row() {
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" | tee -a policy.tsv
}
phase() {
    label=$1
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" | tee -a policy-cases.tsv
}
probe() (
    host=$1
    shift
    actor=${actor:-caller}
    input=$*
    for name in $input; do test -s "fixtures/$name.der"; done
    set --
    for name in $input; do set -- "$@" "fixtures/$name.der"; done
    set -- "$verifier" "$host" "$@"
    case $actor in
      root) set -- sudo -n -H "$@" ;;
      nobody) set -- sudo -n -H -u nobody "$@" ;;
    esac
    rc=0
    out=$("$@") || rc=$?
    row "$label" "$actor" native "$host" "$rc" "$input" "$out"
    if test "${label%%-*}" = unknown && test "$rc" != 1; then exit 1; fi
)
phase unknown live 'no synthetic settings'
probe localhost leaf issuer
probe allowed.test leaf issuer
phase unknown-supplied live "server also supplies root"
probe localhost leaf issuer root
[ "$mode" = matrix ] || exit 0
port=18682
sys=/Library/Keychains/System.keychain
work=$(mktemp -d /private/tmp/ca-matrix.XXXXXX)
ukc="$work/trial.keychain"
right=com.apple.trust-settings.user
restore=0
restore_right() {
    if [ "$restore" = 1 ]; then
        sudo -n security authorizationdb write "$right" <"$work/right.plist" || return 1
        restore=0
    fi
}
cleanup() {
    restore_right || echo "INVALID restoration"
    if [ -n "${server:-}" ]; then kill "$server" || :; fi
    if [ -f "$ukc" ]; then security delete-keychain "$ukc" || :; fi
}
trap cleanup EXIT
trap 'exit 2' INT TERM HUP
openssl35/bin/openssl s_server -accept "127.0.0.1:$port" -www -tls1_2 -cert fixtures/leaf.pem -key fixtures/leaf.key -cert_chain fixtures/issuer.pem >"$work/server" 2>&1 &
server=$!
sleep 1
kill -0 "$server" || { cat "$work/server"; exit 2; }
/usr/bin/curl -V
request() (
    host=$1
    actor=${actor:-caller}
    set -- /usr/bin/curl -q -sS --noproxy '*' -o /dev/null -w '%{time_total}' --max-time 5 --resolve "$host:$port:127.0.0.1" "https://$host:$port/"
    case $actor in root) set -- sudo -n -H "$@";; nobody) set -- sudo -n -H -u nobody "$@";; esac
    rc=0
    elapsed=$("$@") || rc=$?
    case $rc in
        0) status=ok;; 51|60) status=certificate;; 35) status=handshake;; *) status=other;;
    esac
    row "$label" "$actor" apple-curl "$host" "$rc" 'leaf issuer' "$status seconds=$elapsed"
    if [ "$actor" = caller ] && [ -n "${CA_HOOK:-}" ]; then
        rc=0
        sh "$CA_HOOK" "$label" "$host" "$port" || rc=$?
        row "$label" "$actor" hook "$host" "$rc" 'leaf issuer' "$CA_HOOK"
    fi
)
admin() {
    cert=$1; shift
    echo "admin $cert $*"
    sudo -n security add-trusted-cert -d -k "$sys" "$@" "fixtures/$cert.pem" || return 1
    sleep 2
}
unset_admin() {
    sudo -n security remove-trusted-cert -d "fixtures/$1.pem"
}
remove_object() {
    sudo -n security delete-certificate -Z "$(cat "fixtures/$1.sha1")" "$sys"
}
pair() {
    probe localhost leaf issuer
    probe allowed.test leaf issuer
}
actors() (
    for actor in caller root nobody; do
        pair
        request localhost
    done
)
label=unknown
request localhost
phase trusted admin 'root trustRoot'
admin root -r trustRoot
pair
probe wrong.invalid leaf issuer
controls
request localhost
request allowed.test
request wrong.invalid
phase paths admin 'root trustRoot'
probe localhost leaf
probe localhost leaf issuer root
probe localhost leaf issuer same
probe localhost leaf issuer alt
probe localhost leaf cross alt
probe localhost leaf cross issuer
probe localhost leaf issuer cross
probe 127.0.0.1 leaf issuer
probe - leaf issuer
phase scoped admin 'issuer deny ssl localhost'
admin issuer -r deny -p ssl -s localhost
for host in localhost allowed.test LOCALHOST localhost. ALLOWED.TEST allowed.test. wrong.invalid 127.0.0.1 -; do
    probe "$host" leaf issuer
    [ "$host" = - ] || request "$host"
done
phase scoped-absent admin 'delete issuer object, retain trust record'
remove_object issuer
pair
unset_admin issuer
phase global admin 'issuer deny'
admin issuer -r deny
pair
request localhost
request allowed.test
phase alternate admin 'alt trustRoot alongside root, issuer denied'
admin alt -r trustRoot
probe localhost leaf cross
probe localhost leaf issuer cross
probe localhost leaf cross issuer
probe localhost leaf cross alt issuer root
unset_admin issuer
remove_object issuer
unset_admin alt
for kind in unrelated unspecified ssl keyusage application; do
    case "$kind" in
       unrelated) set -- -r deny -p smime ;;
       unspecified) set -- -r unspecified ;;
       ssl) set -- -r deny -p ssl ;;
       keyusage) set -- -r deny -p ssl -u 1 ;;
       application) set -- -r deny -p ssl -a /usr/bin/curl ;;
    esac
    phase "$kind" admin "issuer $*"
    if admin issuer "$@"; then
        pair
        [ "$kind" != application ] || request localhost
        unset_admin issuer
        remove_object issuer
    else
        echo "UNVERIFIED $kind"
    fi
done
phase allowed-error admin 'root trustRoot ssl allow hostnameMismatch'
unset_admin root
admin root -r trustRoot -p ssl -e hostnameMismatch
probe wrong.invalid leaf issuer
unset_admin root
phase trust-as-root admin 'issuer trustAsRoot, root setting removed'
admin issuer -r trustAsRoot
pair
probe localhost leaf
unset_admin issuer
remove_object issuer
phase admin-deny admin 'root deny ssl'
admin root -r deny -p ssl
actors
unset_admin root
admin root -r trustRoot
phase user-deny user 'root deny ssl vs admin trustRoot'
security create-keychain -p '' "$ukc"
security unlock-keychain -p '' "$ukc"
sudo -n security authorizationdb read "$right" >"$work/right.plist"
test -s "$work/right.plist"
restore=1
sudo -n security authorizationdb write "$right" allow
if security add-trusted-cert -r deny -p ssl -k "$ukc" fixtures/root.pem; then
    actors
    security remove-trusted-cert fixtures/root.pem
else
    echo 'UNVERIFIED user deny'
fi
restore_right
unset_admin root
remove_object root
phase consumer-control admin 'r1 trustRoot'
admin r1 -r trustRoot
trial() { probe trust-case.test leaf-i1 "$1" r1; }
copies() {
    for variant in i1 i1-s-flipped i1-long-length i1-trailing-byte i1-sigalg-null i1-padded-r; do
        trial "$variant"
    done
}
copies
phase consumer-062-066 admin 'i1 global deny, object removed'
admin i1 -r deny
remove_object i1
copies
unset_admin i1
phase consumer-068-071 admin 'i1 ssl deny trust-case.test'
admin i1 -r deny -p ssl -s trust-case.test
remove_object i1
copies
unset_admin i1
phase consumer-069 admin 'i1 ssl deny elsewhere'
admin i1 -r deny -p ssl -s elsewhere.test
trial i1
unset_admin i1
remove_object i1
phase consumer-070 admin 'r1 ssl deny trust-case.test'
unset_admin r1
admin r1 -r deny -p ssl -s trust-case.test
trial i1
unset_admin r1
phase consumer-074 admin 'r1 trustRoot, global i1 veto plus unrelated host veto on extra issuer'
admin r1 -r trustRoot
admin issuer -r deny -p ssl -s elsewhere.test
admin i1 -r deny
trial i1
unset_admin issuer
unset_admin i1
unset_admin r1
share=ca-certs/share/ca-certs
tele=004517C469AE2ED067D29F67597844612D3A2E4E
if test -s "$share/blocked/$tele.pem"; then
    cp "$share/blocked/$tele.pem" fixtures/tele.pem
    echo "$tele" >fixtures/tele.sha1
    /usr/bin/openssl x509 -in fixtures/tele.pem -outform der -out fixtures/tele.der
    phase telesec-before live 'no changes'
    probe - tele
    phase telesec admin 'deny ssl TeleSec, delete object'
    admin tele -r deny -p ssl
    remove_object tele
    probe - tele
    unset_admin tele
else
    echo 'UNVERIFIED TeleSec archive unavailable'
fi
controls
echo "COMPLETE policy rows=$(wc -l <policy.tsv)"
