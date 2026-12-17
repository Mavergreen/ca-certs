#!/bin/sh
# platform: host-agnostic
# spec: .github/workflows/release.yml -- ${{ }} is pasted into a run: script's text before the shell sees it, so a
#       value derived from a tag name becomes shell in the step that holds SPARKLE_PRIVATE_KEY; values
#       reach run: scripts through env: instead
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
W="$R/.github/workflows/release.yml"
RECONCILE_W="$R/.github/workflows/reconcile.yml"

scenario "no run: script interpolates \${{ }}"
bad="$(awk '
  function indent(s) { match(s, /^ */); return RLENGTH }
  inrun && NF && indent($0) <= runind { inrun = 0 }
  inrun && index($0, "${{") { print FILENAME ":" NR ": " $0; next }
  /^ *(- )?run: *[|>][-+]? *$/ { inrun = 1; runind = indent($0); next }
  /^ *(- )?run: / && index($0, "${{") { print FILENAME ":" NR ": " $0 }
' "$W")"
[ -z "$bad" ] || fail "pass these through env: and use \"\$NAME\" in the script:
$bad"

scenario "no tags: trigger -- a workflow_dispatch covers every case a tag used to"
if grep -qE '^[[:space:]]*tags:' "$W"; then
  fail "release.yml still has a tags: trigger; SKILL.md \"Release workflow\" says a new repo adds none"
fi

scenario "the tag branch and its check-release-tag.sh call are gone"
if grep -q 'check-release-tag' "$W"; then
  fail "release.yml must not call build/check-release-tag.sh -- the tag trigger is retired, and so is the script"
fi
if grep -q 'GITHUB_REF_TYPE' "$W"; then
  fail "release.yml must not branch on GITHUB_REF_TYPE -- there is no tag-triggered path left to branch on"
fi

scenario "the ver step takes the publish decision from release-decision.sh and maps its outputs"
VER_RUN="$(awk '/name: Derive version and release plan/{f=1} f&&/^  version-check:/{exit} f' "$W")"
printf '%s\n' "$VER_RUN" | grep -qF 'release-decision.sh" --product ca-certs --repo "$GITHUB_REPOSITORY"' \
  || fail "the ver step must call release-decision.sh --product ca-certs --repo \"\$GITHUB_REPOSITORY\""
for v in LOCAL_RELEASE GH_TOKEN; do
  printf '%s\n' "$VER_RUN" | grep -qE "^ +$v: " || fail "the ver step must pass $v in env:"
done
for o in version publish mode; do
  printf '%s\n' "$VER_RUN" | grep -qF "get $o" || fail "the ver step must read the decision's $o= line"
done
printf '%s\n' "$VER_RUN" | grep -qF 'echo "full=$full"; echo "publish=$rel"; echo "mode=$mode"' \
  || fail "the ver step must write full, publish and mode to GITHUB_OUTPUT: the jobs after it read those names"
for dead in release-mode.sh release-version.sh release-needed.sh RECONCILE; do
  if printf '%s\n' "$VER_RUN" | grep -qF "$dead"; then fail "the ver step must not hand-roll the decision: it still mentions $dead"; fi
done

scenario "the reconcile caller dispatches with reconcile=true, not shipyard's local_release=true default"
grep -q 'dispatch-field: *reconcile=true' "$RECONCILE_W" \
  || fail "reconcile.yml must pass 'with: dispatch-field: reconcile=true' to the reusable workflow -- its default (local_release=true) always cuts N+1 ungated"

scenario "release.yml declares a workflow_dispatch boolean input named reconcile, default false"
grep -qE '^ *reconcile:$' "$W" || fail "release.yml's workflow_dispatch.inputs must declare a 'reconcile:' key"
awk '/^ *reconcile:$/{f=1;next} f && /type:/{print;exit}' "$W" | grep -q 'boolean' \
  || fail "the reconcile input must be type: boolean"
awk '/^ *reconcile:$/{f=1;next} f && /default:/{print;exit}' "$W" | grep -q 'false' \
  || fail "the reconcile input must default to false"
awk '/^ *reconcile:$/{f=1;next} f && /description:/{print;exit}' "$W" | grep -q 'reconcile backstop' \
  || fail "the reconcile input's description should say it is set by the nightly reconcile backstop"

job() { awk -v j="  $1:" '$0 == j { f = 1; print; next } f && /^  [A-Za-z]/ { exit } f { print }' "$W"; }
step_run() {  # print the run: | body of the step in job $1 whose header line matches $2
  job "$1" | awk -v s="$2" '
    index($0, s) { f = 1; next }
    f && /^      - / { exit }
    f && /^ *run: \|/ { r = 1; match($0, /^ */); ind = RLENGTH + 2; next }
    r { if (substr($0, 1, ind) ~ /^ +$/ && length($0) > ind) print substr($0, ind + 1)
        else if ($0 !~ /^[[:space:]]*$/) exit
        else print "" }'
}

scenario "an on-mavericks job runs acceptance-onbox.sh on a 10.9 guest, and publish waits for it"
ONM="$(job on-mavericks)"
[ -n "$ONM" ] || fail "release.yml needs an on-mavericks job: tests/acceptance-onbox.sh on Mavergreen/mavericks-vm, the only place the applier meets a real 10.9 trust store before a release ships"
printf '%s\n' "$ONM" | grep -qE '^    needs: \[build\]$' || fail "on-mavericks must need [build], whose ca-certs-dist artifact it installs"
printf '%s\n' "$ONM" | grep -q 'uses: Mavergreen/mavericks-vm@v1' || fail "on-mavericks must boot its guest with Mavergreen/mavericks-vm@v1"
printf '%s\n' "$ONM" | grep -qE '^ +sync-time: true$' \
  || fail "on-mavericks must pass sync-time: true -- verify-cert judges validity dates by the guest's clock, and a cached guest's clock is stale"
job publish | grep -E '^    needs:' | grep -q 'on-mavericks' || fail "publish must need on-mavericks, so no release ships that failed on the guest"

scenario "on-macos runs acceptance-onbox.sh on Intel, modern-smoke on Apple Silicon, and publish waits for both"
for j in on-macos modern-smoke; do
  J="$(job "$j")"
  [ -n "$J" ] || fail "release.yml needs a $j job: tests/acceptance-onbox.sh on the newest macOS runners, where the product promises to change no trust settings"
  printf '%s\n' "$J" | grep -qE '^    needs: \[ver, build\]$' || fail "$j must need [ver, build]: build's ca-certs-dist artifact, and ver's publish decision"
  printf '%s\n' "$J" | grep -qxF "    if: needs.ver.outputs.publish == 'yes'" || fail "$j runs only in a run that publishes: its if: must be needs.ver.outputs.publish == 'yes'"
  job publish | grep -E '^    needs:' | grep -qw "$j" || fail "publish must need $j, so no release ships that failed on a modern Mac"
done
job on-macos | grep -qxF '    runs-on: macos-26-intel' || fail "on-macos must run on macos-26-intel: the Intel leg, with the Apple-tool oracles"
job modern-smoke | grep -qxF '    runs-on: macos-26' || fail "modern-smoke must run on macos-26: Apple Silicon, where the arm64 slices run"
for j in on-macos:0 modern-smoke:1; do
  step_env="$(job "${j%:*}" | awk '/name: Acceptance on this runner.s macOS/ { f = 1; next } f && /^ +WANT_ARM64:/ { print; exit } f && /^      - / { exit }')"
  printf '%s\n' "$step_env" | grep -qE "WANT_ARM64: '${j#*:}'$" || fail "${j%:*}'s acceptance step must set WANT_ARM64: '${j#*:}', the hardware it tests"
done

scenario "modern-smoke runs the pkg's arm64 compiler on the installed product, and uninstalls it whatever happened"
SMOKE="$(step_run modern-smoke 'name: The arm64 compiler on the installed pkg')"
[ -n "$SMOKE" ] || fail "modern-smoke needs a step named 'The arm64 compiler on the installed pkg'"
printf '%s\n' "$SMOKE" | grep -q 'sudo arch -arm64 "$tree/libexec/ca-certs-compile"' \
  || fail "modern-smoke must run the installed compiler's arm64 slice by name (arch -arm64), so Rosetta cannot stand in for it"
printf '%s\n' "$SMOKE" | grep -q 'mavergreen-trust 2' || fail "modern-smoke must check the format line"
printf '%s\n' "$SMOKE" | grep -q 'openssl x509' || fail "modern-smoke must parse every anchor certificate"
# spec: payload/libexec/ca-certs-lib.sh ca_compile -- the postinstall and the daemon's RunAtLoad compile too, so which build is current is not the smoke's to know
if printf '%s\n' "$SMOKE" | grep -q 'build-[01]'; then fail "modern-smoke must not assume which build is current: the postinstall and RunAtLoad compile before it does"; fi
printf '%s\n' "$SMOKE" | grep -qF 'build-[0-9]*' || fail "modern-smoke must check that current names a build-<n>"
printf '%s\n' "$SMOKE" | grep -qF '[ -d "$b" ]' || fail "modern-smoke must check that the build current names exists"
printf '%s\n' "$SMOKE" | tail -n 2 | head -n 1 | grep -q '^sudo /usr/local/bin/mavergreen uninstall ca-certs' \
  || fail "modern-smoke must uninstall after the checks, whatever they found, so the runner is left as it was"
# platform: a subshell on the left of || runs with set -e off, so each of its commands must check its own status
printf '%s\n' "$SMOKE" | awk '/^\($/ { s = 1 } /^\) \|\| status=\$\?$/ { s = 0 } s && /installer -pkg/ { found = 1 } END { exit !found }' \
  || fail "modern-smoke must install inside the checks' subshell, so a failed install still reaches the uninstall"
if printf '%s\n' "$SMOKE" | awk '/^\($/ { s = 1 } /^\) \|\| status=\$\?$/ { s = 0 } s && /^ *set -e/ { found = 1 } END { exit !found }'; then
  fail "modern-smoke's checks subshell sits left of ||, where set -e does nothing; each command must check its own status"
fi

ONB="$(mktemp -d "${TMPDIR:-/tmp}/release-onmavericks.XXXXXX")"
trap 'rm -rf "$ONB"' EXIT
step_run on-mavericks 'uses: Mavergreen/mavericks-vm@v1' > "$ONB/guest.sh"
[ -s "$ONB/guest.sh" ] || fail "could not extract the mavericks-vm step's run: text from on-mavericks"
step_run on-macos "name: Acceptance on this runner's macOS" > "$ONB/macos.sh"
[ -s "$ONB/macos.sh" ] || fail "on-macos needs a step named \"Acceptance on this runner's macOS\""
step_run modern-smoke "name: Acceptance on this runner's macOS" > "$ONB/smoke.sh"
cmp -s "$ONB/macos.sh" "$ONB/smoke.sh" || fail "on-macos and modern-smoke must run one acceptance step, differing only in WANT_ARM64"
for j in on-mavericks on-macos modern-smoke; do
  step_run "$j" 'name: The latest published release, to upgrade from' > "$ONB/previous-$j.sh"
  [ -s "$ONB/previous-$j.sh" ] || fail "$j needs a step named 'The latest published release, to upgrade from' that fetches the pkg it upgrades from"
done

# spec: tests/compile-onbox.sh -- it needs root and CA_CERTS_ONBOX=1, so the repo-test loop (not root) keeps skipping it, and each
#       on-box job runs it on its own, after acceptance-onbox.sh's uninstall has restored the system
scenario "compile-onbox.sh: the macOS repo-test loop still skips it; on-macos and modern-smoke run it in one step, last, on their own slice"
step_run on-macos 'name: macOS repo tests and Apple package oracle' | grep -qE '^ *case "\$test" in .*tests/compile-onbox\.sh.*\) continue ;; esac$' \
  || fail "on-macos's repo-test loop runs as the runner user, not root: it must keep skipping tests/compile-onbox.sh"
step_run on-macos "name: The shipped compiler on this runner's trust settings" > "$ONB/onbox-macos.sh"
[ -s "$ONB/onbox-macos.sh" ] || fail "on-macos needs a step named \"The shipped compiler on this runner's trust settings\" that runs tests/compile-onbox.sh"
step_run modern-smoke "name: The shipped compiler on this runner's trust settings" > "$ONB/onbox-smoke.sh"
cmp -s "$ONB/onbox-macos.sh" "$ONB/onbox-smoke.sh" || fail "on-macos and modern-smoke must run one compile-onbox step, differing only in SLICE"
for j in on-macos:x86_64 modern-smoke:arm64; do
  J="$(job "${j%:*}")"
  printf '%s\n' "$J" | awk '/name: The shipped compiler on this runner.s trust settings/ { f = 1; next } f && /^ +SLICE:/ { print; exit } f && /^      - / { exit }' \
    | grep -qE "SLICE: ${j#*:}$" || fail "${j%:*}'s compile-onbox step must set SLICE: ${j#*:}, the slice its hardware runs"
  last="$(printf '%s\n' "$J" | grep -E '^      - (name|uses):' | tail -n 1)"
  [ "$last" = "      - name: The shipped compiler on this runner's trust settings" ] \
    || fail "${j%:*} must run compile-onbox.sh last, after every step that installs the pkg has uninstalled it; its last step is: $last"
  printf '%s\n' "$J" | grep -qE '^      - name: Install shipyard' || fail "${j%:*} must install shipyard: the compile-onbox step reads the pkg with pkg_read.sh"
done

scenario "compile-onbox.sh: on-mavericks extracts the shipped compiler and cross-builds onbox_user_dump before booting the guest"
ONM_STEPS="$(job on-mavericks | grep -E '^      - (name|uses):')"
printf '%s\n' "$ONM_STEPS" | awk '/name: The shipped compiler, and onbox_user_dump built for 10.9/ { p = NR } /uses: Mavergreen\/mavericks-vm@v1/ { v = NR } END { exit !(p && v && p < v) }' \
  || fail "on-mavericks needs a step 'The shipped compiler, and onbox_user_dump built for 10.9' before the guest boots: the guest is promised no cc"
PREP="$(step_run on-mavericks 'name: The shipped compiler, and onbox_user_dump built for 10.9')"
printf '%s\n' "$PREP" | grep -q 'pkg_read.sh" payload "$pkg"' || fail "on-mavericks must take the compiler from the pkg's payload, so the release binary is what the guest runs"
printf '%s\n' "$PREP" | grep -q 'cc-env.sh" --sh --arch x86_64' || fail "on-mavericks must cross-build onbox_user_dump with shipyard's pinned x86_64 toolchain"
printf '%s\n' "$PREP" | grep -q 'tests/compile/onbox_user_dump.c' || fail "on-mavericks must build tests/compile/onbox_user_dump.c"

mkdir -p "$ONB/bin"
cat > "$ONB/bin/sysctl" <<'FAKESYSCTL'
#!/bin/sh
[ "$*" = "-n hw.optional.arm64" ] || { echo "fake-sysctl: unsupported: $*" >&2; exit 1; }
[ -n "${FAKE_ARM64:-}" ] || { echo "sysctl: unknown oid 'hw.optional.arm64'" >&2; exit 1; }
echo "$FAKE_ARM64"
FAKESYSCTL
chmod +x "$ONB/bin/sysctl"
# platform: never the host's sudo -- this stands in for it ahead of it on PATH and only marks what it runs as root
cat > "$ONB/bin/sudo" <<'FAKESUDO'
#!/bin/sh
FAKE_SUDO=1 exec "$@"
FAKESUDO
chmod +x "$ONB/bin/sudo"
[ "$(PATH="$ONB/bin:$PATH" command -v sudo)" = "$ONB/bin/sudo" ] || fail "the fake sudo must come first on PATH"
compile_stub() {  # $1=dir; $2=exit status: a tests/compile-onbox.sh that records its environment in $1/compile-args and its turn in $1/order
  printf '#!/bin/sh\necho compile >> "%s/order"\nprintf "%%s|%%s|%%s|%%s|%%s|%%s|%%s\\n" "${FAKE_SUDO:-}" "${CA_CERTS_ONBOX:-}" "${CA_CERTS_COMPILE:-}" "${CA_CERTS_ONBOX_USER_DUMP:-}" "${CA_CERTS_ONBOX_USER:-}" "${CA_CERTS_ONBOX_AUTHDB:-}" "$*" > "%s/compile-args"\nexit %s\n' \
    "$1" "$1" "$2" > "$1/tests/compile-onbox.sh"
}
acceptance() {  # $1=step script; $2=stub exit status; $3=1 to stage a previous pkg; $4=hw.optional.arm64 ('' = no such oid); $5=WANT_ARM64; $6=compile-onbox stub exit status (default 0)
  rm -rf "$ONB/g"; mkdir -p "$ONB/g/dist" "$ONB/g/tests" "$ONB/g/previous" "$ONB/g/build"
  printf '#!/bin/sh\necho "$*" > "%s/g/capture-args"\nexit %s\n' "$ONB" "${CAPTURE_STATUS:-0}" > "$ONB/g/build/capture-109-roots.sh"
  : > "$ONB/g/dist/ca-certs-9.9.9-mavericks.2.pkg"; : > "$ONB/g/dist/roots.txt"; : > "$ONB/g/dist/ca-certs.xml"
  [ "$3" != 1 ] || : > "$ONB/g/previous/ca-certs-9.9.9-mavericks.1.pkg"
  printf '#!/bin/sh\necho acceptance >> "%s/g/order"\nprintf "%%s|%%s\\n" "${CA_CERTS_ONBOX:-}" "$*" > "%s/g/args"\nexit %s\n' "$ONB" "$ONB" "$2" > "$ONB/g/tests/acceptance-onbox.sh"
  compile_stub "$ONB/g" "${6:-0}"
  : > "$ONB/g/dist/ca-certs-9.9.9-mavericks.2-macos-universal.tar.gz"
  printf '#!/bin/sh\necho installed >> "%s/g/proof-order"\nprintf "%%s|%%s\\n" "${CA_CERTS_ONBOX:-}" "$*" > "%s/g/installed-args"\nexit %s\n' "$ONB" "$ONB" "${INSTALLED_STATUS:-0}" > "$ONB/g/tests/installed-store-onbox.sh"
  printf '#!/bin/sh\necho standalone >> "%s/g/proof-order"\nprintf "%%s|%%s|%%s\\n" "${CA_CERTS_ONBOX:-}" "${CA_CERTS_ONBOX_ADMIN_DENY:-}" "$*" > "%s/g/standalone-args"\nexit %s\n' "$ONB" "$ONB" "${STANDALONE_STATUS:-0}" > "$ONB/g/tests/standalone-onbox.sh"
  ( cd "$ONB/g" && PATH="$ONB/bin:$PATH" FAKE_ARM64="$4" WANT_ARM64="$5" sh -e "$1" ) > "$ONB/g/log" 2>&1
}
for step in guest macos; do
  scenario "the $step step passes the pkg, and the previous release's pkg when there is one, to acceptance-onbox.sh"
  rc=0; acceptance "$ONB/$step.sh" 0 0 1 1 || rc=$?
  [ "$rc" -eq 0 ] || fail "$step: with acceptance-onbox.sh passing and no previous release, the step must pass, exited $rc: $(cat "$ONB/g/log")"
  [ "$(cat "$ONB/g/args")" = "1|dist/ca-certs-9.9.9-mavericks.2.pkg" ] \
    || fail "$step: with no previous release, want CA_CERTS_ONBOX=1 and the one pkg, got: $(cat "$ONB/g/args")"
  rc=0; acceptance "$ONB/$step.sh" 0 1 1 1 || rc=$?
  [ "$rc" -eq 0 ] || fail "$step: with a previous release staged, the step must pass, exited $rc: $(cat "$ONB/g/log")"
  [ "$(cat "$ONB/g/args")" = "1|dist/ca-certs-9.9.9-mavericks.2.pkg previous/ca-certs-9.9.9-mavericks.1.pkg" ] \
    || fail "$step: with a previous release staged, want the pkg and then the previous pkg, got: $(cat "$ONB/g/args")"
  rc=0; acceptance "$ONB/$step.sh" 77 0 1 1 || rc=$?
  [ "$rc" -ne 0 ] || fail "$step: acceptance-onbox.sh exiting 77 (a skip) must fail the step: this job exists so that it runs"
  rc=0; acceptance "$ONB/$step.sh" 1 1 1 1 || rc=$?
  [ "$rc" -ne 0 ] || fail "$step: acceptance-onbox.sh failing must fail the step"
done

scenario "the guest step runs compile-onbox.sh after acceptance-onbox.sh, as root, on the shipped compiler, with the ssh user as test user"
rc=0; acceptance "$ONB/guest.sh" 0 0 1 1 || rc=$?
[ "$rc" -eq 0 ] || fail "guest: with both tests passing, the step must pass, exited $rc: $(cat "$ONB/g/log")"
[ "$(cat "$ONB/g/order")" = "$(printf 'acceptance\ncompile')" ] || fail "guest: compile-onbox.sh must run once, after acceptance-onbox.sh, got: $(cat "$ONB/g/order")"
g="$(cd "$ONB/g" && pwd)"
want="1|1|$g/onbox/ca-certs-compile|$g/onbox/onbox_user_dump|$(id -un)|1|"
[ "$(cat "$ONB/g/compile-args")" = "$want" ] \
  || fail "guest: want compile-onbox.sh under sudo with CA_CERTS_ONBOX=1, the shipped compiler, the cross-built helper, the ssh user and CA_CERTS_ONBOX_AUTHDB=1 (the disposable VM alone may open com.apple.trust-settings.user, which no ssh session can otherwise be granted): want $want, got $(cat "$ONB/g/compile-args")"
rc=0; acceptance "$ONB/guest.sh" 0 0 1 1 77 || rc=$?
[ "$rc" -ne 0 ] || fail "guest: compile-onbox.sh exiting 77 (a skip) must fail the step"
rc=0; acceptance "$ONB/guest.sh" 0 0 1 1 1 || rc=$?
[ "$rc" -ne 0 ] || fail "guest: compile-onbox.sh failing must fail the step"
rc=0; acceptance "$ONB/guest.sh" 1 0 1 1 || rc=$?
[ "$rc" -ne 0 ] || fail "guest: acceptance-onbox.sh failing must fail the step"
[ ! -e "$ONB/g/compile-args" ] || fail "guest: compile-onbox.sh must not run after acceptance-onbox.sh failed: its uninstall may not have restored the system"

scenario "the guest step checks the fixture against the guest's own system, and a difference fails the step"
rc=0; acceptance "$ONB/guest.sh" 0 0 1 1 || rc=$?
[ "$rc" -eq 0 ] || fail "guest: the step must pass when the fixture matches, exited $rc: $(cat "$ONB/g/log")"
[ "$(cat "$ONB/g/capture-args")" = "--check ingredients/mavericks-109-roots" ] \
  || fail "guest: want capture-109-roots.sh --check ingredients/mavericks-109-roots, got: $(cat "$ONB/g/capture-args")"
rc=0; ( CAPTURE_STATUS=1; export CAPTURE_STATUS; acceptance "$ONB/guest.sh" 0 0 1 1 ) || rc=$?
[ "$rc" -ne 0 ] || fail "guest: capture-109-roots.sh --check failing must fail the step"

scenario "the guest step compares the installed store with the archive's, then runs --standalone as the ssh user, before the fixture check; a skip or failure fails it"
rc=0; acceptance "$ONB/guest.sh" 0 0 1 1 || rc=$?
[ "$rc" -eq 0 ] || fail "guest: with every proof passing, the step must pass, exited $rc: $(cat "$ONB/g/log")"
[ "$(cat "$ONB/g/proof-order")" = "$(printf 'installed\nstandalone')" ] || fail "guest: want installed-store-onbox.sh, then standalone-onbox.sh, got: $(cat "$ONB/g/proof-order")"
[ "$(cat "$ONB/g/installed-args")" = "1|dist/ca-certs-9.9.9-mavericks.2.pkg dist/ca-certs-9.9.9-mavericks.2-macos-universal.tar.gz" ] \
  || fail "guest: installed-store-onbox.sh wants CA_CERTS_ONBOX=1, the pkg and the archive, got: $(cat "$ONB/g/installed-args")"
[ "$(cat "$ONB/g/standalone-args")" = "1|1|dist/ca-certs-9.9.9-mavericks.2-macos-universal.tar.gz" ] \
  || fail "guest: standalone-onbox.sh wants CA_CERTS_ONBOX=1, CA_CERTS_ONBOX_ADMIN_DENY=1 (its admin-Deny proof may not skip on the guest) and the archive, got: $(cat "$ONB/g/standalone-args")"
step_run on-mavericks 'uses: Mavergreen/mavericks-vm@v1' | grep -E 'standalone-onbox\.sh|installed-store-onbox\.sh' | grep -q 'sudo' \
  && fail "guest: standalone-onbox.sh refuses root, and the installed-store test runs sudo itself: neither may be run under sudo"
rc=0; ( INSTALLED_STATUS=77; export INSTALLED_STATUS; acceptance "$ONB/guest.sh" 0 0 1 1 ) || rc=$?
[ "$rc" -ne 0 ] || fail "guest: installed-store-onbox.sh exiting 77 (a skip) must fail the step"
rc=0; ( INSTALLED_STATUS=1; export INSTALLED_STATUS; acceptance "$ONB/guest.sh" 0 0 1 1 ) || rc=$?
[ "$rc" -ne 0 ] || fail "guest: a differing installed store must fail the step"
rc=0; ( STANDALONE_STATUS=77; export STANDALONE_STATUS; acceptance "$ONB/guest.sh" 0 0 1 1 ) || rc=$?
[ "$rc" -ne 0 ] || fail "guest: standalone-onbox.sh exiting 77 (a skip) must fail the step"
rc=0; ( STANDALONE_STATUS=1; export STANDALONE_STATUS; acceptance "$ONB/guest.sh" 0 0 1 1 ) || rc=$?
[ "$rc" -ne 0 ] || fail "guest: standalone-onbox.sh failing must fail the step"
[ ! -e "$ONB/g/capture-args" ] || fail "guest: the fixture check must not run after a failed standalone proof"

scenario "the macOS repo-test loop skips the two onbox tests that need CA_CERTS_ONBOX=1, which exit 77 without it"
for t in installed-store-onbox standalone-onbox; do
  step_run on-macos 'name: macOS repo tests and Apple package oracle' | grep -qE "^ *case \"\\\$test\" in .*tests/$t\.sh.*\) continue ;; esac\$" \
    || fail "on-macos's repo-test loop must skip tests/$t.sh: it exits 77 without CA_CERTS_ONBOX=1, and the loop would fail on it"
done

scenario "on-macos and modern-smoke time out no later than 35 minutes, and each runs the archive's own --run check"
for j in on-macos modern-smoke; do
  job "$j" | grep -qxF '    timeout-minutes: 35' || fail "$j must set timeout-minutes: 35, room for the rebuild and the archive proofs"
done
step_run on-macos 'name: The standalone archive runs on this runner' > "$ONB/run-macos.sh"
step_run modern-smoke 'name: The standalone archive runs on this runner' > "$ONB/run-smoke.sh"
[ -s "$ONB/run-macos.sh" ] || fail "on-macos needs a step named 'The standalone archive runs on this runner'"
cmp -s "$ONB/run-macos.sh" "$ONB/run-smoke.sh" || fail "on-macos and modern-smoke must run one archive --run step"
grep -qF 'check-standalone-archive.sh" --run "$archive"' "$ONB/run-macos.sh" || fail "the archive step must run check-standalone-archive.sh --run on the dist archive"
grep -qF 'ca-certs-*-macos-universal.tar.gz' "$ONB/run-macos.sh" || fail "the archive step must take the dist archive by its name"

job on-macos | awk '/name: The standalone archive runs/ { f = 1; next } /^      - / { f = 0 } f && /^          CLANG22_HOST: mac109$/ { ok = 1 } END { exit !ok }' \
  || fail "the Intel archive checker needs the native clang22 readers"

if job on-macos | grep -qF 'build/build-compiler.sh'; then
  fail "keep the compiler rebuild off the Intel runner"
fi

scenario "modern-smoke rebuilds the store from the checkout and compares all five files with the dist archive's"
REB="$(step_run modern-smoke "name: Rebuild the store here and compare it with the archive's")"
[ -n "$REB" ] || fail "modern-smoke needs a step named \"Rebuild the store here and compare it with the archive's\""
for need in 'build/build-bundle.sh' 'build/build-compiler.sh' 'build/package-archive.sh --version "$VER"' 'build/compare-store.sh --exact' '"dist/ca-certs-$VER-macos-universal.tar.gz"'; do
  printf '%s\n' "$REB" | grep -qF "$need" || fail "the rebuild step must run: $need"
done
job modern-smoke | awk '/name: Rebuild the store here/ { f = 1 } f && /^ +VER:/ { print; exit } f && /^      - / && !/Rebuild/ { exit }' \
  | grep -qF 'needs.ver.outputs.full' || fail "the rebuild step must take VER from needs.ver.outputs.full through env:"
grep -qE -- '--exact' "$R/build/compare-store.sh" && grep -q '"format deny keychain-anchors.pem bundle-anchors.pem inputs"' "$R/build/compare-store.sh" \
  || fail "build/compare-store.sh --exact must compare all five files"

scenario "modern-smoke runs --standalone on the arm64 slice as the runner user, after shipyard is installed and before compile-onbox"
SA="$(step_run modern-smoke "name: The archive's compiler, standalone, as the runner user")"
[ -n "$SA" ] || fail "modern-smoke needs a step named \"The archive's compiler, standalone, as the runner user\""
printf '%s\n' "$SA" | grep -qF 'hw.optional.arm64' || fail "modern-smoke's standalone step must check the arm64 hardware it relies on"
printf '%s\n' "$SA" | grep -qF 'CA_CERTS_ONBOX=1 sh tests/standalone-onbox.sh "$archive"' || fail "modern-smoke must run tests/standalone-onbox.sh on the archive with CA_CERTS_ONBOX=1"
printf '%s\n' "$SA" | grep -q sudo && fail "standalone-onbox.sh refuses root: modern-smoke must run it as the runner user"
printf '%s\n' "$SA" | grep -q CA_CERTS_ONBOX_ADMIN_DENY && fail "modern-smoke must not set CA_CERTS_ONBOX_ADMIN_DENY: only the disposable guest may change its admin trust settings"
printf '%s\n' "$SA" | grep -qF '77 is a skip' || fail "modern-smoke must fail a skip (77) of standalone-onbox.sh"
job modern-smoke | grep -E '^      - (name|uses):' | awk '
  /Install shipyard/ { i = NR } /The standalone archive runs on this runner/ { c = NR }
  /The archive.s compiler, standalone/ { s = NR } /The shipped compiler on this runner/ { o = NR }
  END { exit !(i && c && s && o && i < c && c < s && s < o) }' \
  || fail "modern-smoke must order: Install shipyard, the archive --run check, the standalone proof, then compile-onbox last"

scenario "the build job's strict repo-test step exports CA_BUILD, so tests/package-pkg.sh's upgrade scenario compiles instead of skipping"
STRICT="$(step_run build 'name: Every portable repo test runs on Linux')"
printf '%s\n' "$STRICT" | grep -qF '. build/lib.sh' || fail "the strict step must source build/lib.sh, which exports CA_BUILD"
printf '%s\n' "$STRICT" | awk '/build\/lib.sh/ { l = NR } /run-repo-tests.sh/ { r = NR } END { exit !(l && r && l < r) }' \
  || fail "the strict step must source build/lib.sh before run-repo-tests.sh"
printf '%s\n' "$STRICT" | grep -qF -- '--strict-host' || fail "the strict step must keep run-repo-tests.sh --strict-host"

scenario "the macOS compile-onbox step thins the pkg's compiler to SLICE and runs compile-onbox.sh on it as root; a skip fails it"
mkdir -p "$ONB/shipyard"
cat > "$ONB/shipyard/product-name.sh" <<'FAKEPN'
#!/bin/sh
[ "$*" = "identifier ca-certs" ] || { echo "fake-product-name: unsupported: $*" >&2; exit 1; }
echo dev.mavergreen.ca-certs
FAKEPN
cat > "$ONB/shipyard/pkg_read.sh" <<'FAKEPR'
#!/bin/sh
set -eu
[ "$1 $3" = "payload dev.mavergreen.ca-certs" ] && [ -f "$2" ] || { echo "fake-pkg_read: unsupported: $*" >&2; exit 1; }
mkdir -p "$4/usr/local/mavergreen/ca-certs/libexec"
echo universal > "$4/usr/local/mavergreen/ca-certs/libexec/ca-certs-compile"
FAKEPR
cat > "$ONB/bin/lipo" <<'FAKELIPO'
#!/bin/sh
set -eu
[ "$2 $4" = "-thin -output" ] || { echo "fake-lipo: unsupported: $*" >&2; exit 1; }
echo "thin $3 of $(cat "$1")" > "$5"
FAKELIPO
chmod +x "$ONB/shipyard/product-name.sh" "$ONB/shipyard/pkg_read.sh" "$ONB/bin/lipo"
onbox_macos() {  # $1=SLICE; $2=compile-onbox stub exit status
  rm -rf "$ONB/m"; mkdir -p "$ONB/m/dist" "$ONB/m/tests" "$ONB/m/rt"
  : > "$ONB/m/dist/ca-certs-9.9.9-mavericks.2.pkg"
  compile_stub "$ONB/m" "$2"
  ( cd "$ONB/m" && PATH="$ONB/bin:$PATH" SHIPYARD_SCRIPTS="$ONB/shipyard" RUNNER_TEMP="$ONB/m/rt" SLICE="$1" \
      sh -e "$ONB/onbox-macos.sh" ) > "$ONB/m/log" 2>&1
}
for slice in x86_64 arm64; do
  rc=0; onbox_macos "$slice" 0 || rc=$?
  [ "$rc" -eq 0 ] || fail "macOS $slice: with compile-onbox.sh passing, the step must pass, exited $rc: $(cat "$ONB/m/log")"
  want="1|1|$ONB/m/rt/ca-certs-compile-$slice||$(id -un)||"
  [ "$(cat "$ONB/m/compile-args")" = "$want" ] \
    || fail "macOS $slice: want compile-onbox.sh under sudo with CA_CERTS_ONBOX=1 on the thinned shipped compiler, and never CA_CERTS_ONBOX_AUTHDB: a hosted runner is not the disposable VM: want $want, got $(cat "$ONB/m/compile-args")"
  [ "$(cat "$ONB/m/rt/ca-certs-compile-$slice")" = "thin $slice of universal" ] \
    || fail "macOS $slice: CA_CERTS_COMPILE must be the pkg's compiler thinned to $slice, got: $(cat "$ONB/m/rt/ca-certs-compile-$slice")"
done
rc=0; onbox_macos arm64 77 || rc=$?
[ "$rc" -ne 0 ] || fail "macOS: compile-onbox.sh exiting 77 (a skip) must fail the step"
rc=0; onbox_macos arm64 1 || rc=$?
[ "$rc" -ne 0 ] || fail "macOS: compile-onbox.sh failing must fail the step"

scenario "the macos step refuses a runner whose hardware is not what its WANT_ARM64 says"
rc=0; acceptance "$ONB/macos.sh" 0 0 '' 0 || rc=$?
[ "$rc" -eq 0 ] || fail "on Intel (no hw.optional.arm64) with WANT_ARM64=0, the step must pass, exited $rc: $(cat "$ONB/g/log")"
rc=0; acceptance "$ONB/macos.sh" 0 0 1 0 || rc=$?
[ "$rc" -ne 0 ] || fail "an Apple Silicon runner in on-macos must fail the step -- the label did not give the hardware the job tests"
rc=0; acceptance "$ONB/macos.sh" 0 0 '' 1 || rc=$?
[ "$rc" -ne 0 ] || fail "an Intel runner in modern-smoke must fail the step -- a macos-26 label has landed on x86_64 before"
rc=0; acceptance "$ONB/macos.sh" 0 0 0 1 || rc=$?
[ "$rc" -ne 0 ] || fail "hw.optional.arm64=0 in modern-smoke must fail the step"

cat > "$ONB/bin/gh" <<'FAKEGH'
#!/bin/sh
set -eu
echo "$*" >> "$GH_LOG"
[ "${GH_FAKE_FAIL:-0}" != 1 ] || { echo "fake-gh: simulated API failure" >&2; exit 1; }
case "$1 $2" in
  "release list") printf '%s' "$GH_FAKE_LATEST"; [ -z "$GH_FAKE_LATEST" ] || echo ;;
  "release download") d=""; while [ $# -gt 0 ]; do case "$1" in --dir|-D) d="$2"; shift ;; esac; shift; done
                      : > "${d:?}/ca-certs-$GH_FAKE_LATEST.pkg" ;;
  *) echo "fake-gh: unsupported: $*" >&2; exit 1 ;;
esac
FAKEGH
chmod +x "$ONB/bin/gh"
previous() {  # $1=step script; $2=latest tag or empty; $3=1 to fail every gh call
  rm -rf "$ONB/p"; mkdir -p "$ONB/p"; : > "$ONB/p/gh.log"
  ( cd "$ONB/p" && PATH="$ONB/bin:$PATH" GH_LOG="$ONB/p/gh.log" GH_FAKE_LATEST="$2" GH_FAKE_FAIL="$3" \
      GH_TOKEN=dummy GITHUB_REPOSITORY=Mavergreen/ca-certs bash -e "$1" ) > "$ONB/p/log" 2>&1
}
for j in on-mavericks on-macos modern-smoke; do
  scenario "$j's previous-release step downloads the latest release's pkg, fetches nothing when there is none, and fails when gh does"
  rc=0; previous "$ONB/previous-$j.sh" 3.130.0-mavericks.1 0 || rc=$?
  [ "$rc" -eq 0 ] || fail "$j: with a published release, the step must pass, exited $rc: $(cat "$ONB/p/log")"
  [ -f "$ONB/p/previous/ca-certs-3.130.0-mavericks.1.pkg" ] || fail "$j: with a published release, its pkg must land in previous/: $(cat "$ONB/p/gh.log")"
  grep -q 'release list.*--exclude-drafts' "$ONB/p/gh.log" || fail "$j: the latest release must exclude drafts -- a draft is no release anyone installed: $(cat "$ONB/p/gh.log")"
  rc=0; previous "$ONB/previous-$j.sh" "" 0 || rc=$?
  [ "$rc" -eq 0 ] || fail "$j: with no release yet, the step must pass, exited $rc: $(cat "$ONB/p/log")"
  [ -d "$ONB/p/previous" ] && [ -z "$(ls "$ONB/p/previous")" ] || fail "$j: with no release yet, previous/ must exist and be empty"
  grep -q 'release download' "$ONB/p/gh.log" && fail "$j: with no release yet, nothing may be downloaded: $(cat "$ONB/p/gh.log")"
  rc=0; previous "$ONB/previous-$j.sh" 3.130.0-mavericks.1 1 || rc=$?
  [ "$rc" -ne 0 ] || fail "$j: a failing gh must fail the step -- an unanswered lookup must not read as 'no previous release' and skip the upgrade leg"
done
rm -rf "$ONB"; trap - EXIT

scenario "the ver step, actually run: a bot dispatch is gated on the declared state, a person's local_release is not, a failing lookup fails the step"
# spec: .github/workflows/release.yml -- the scenario above only greps the step's text, so a mutation that
#       leaves the wording alone but breaks its EFFECT (GH_TOKEN or LOCAL_RELEASE dropped from the
#       step's env:, a failure swallowed) still passes it. This scenario instead EXTRACTS the step's own
#       env: names and run: text and executes them, so it fails on the effect, not just the wording.
if [ -z "${SHIPYARD_SCRIPTS:-}" ] || [ ! -f "$SHIPYARD_SCRIPTS/release-state.sh" ] \
   || [ ! -f "$SHIPYARD_SCRIPTS/release-decision.sh" ]; then
  echo "release-workflow: SHIPYARD_SCRIPTS not set to an installed shipyard -- skipping the ver-step scenario" >&2
  exit 77
fi
command -v git >/dev/null 2>&1 || { echo "release-workflow: git not found -- skipping the ver-step scenario" >&2; exit 77; }

SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/release-ver-step.XXXXXX")"
trap 'rm -rf "$SANDBOX"' EXIT

# platform: a plain recursive copy, not `git clone` -- a clone reads committed history, and this
#           scenario must exercise whatever release.yml/build/* currently sit in the WORKING TREE
#           (this test run may itself be verifying an uncommitted edit). .git comes along too:
#           release-state.sh's upstream check runs `git ls-files` on build/derive-upstream-version.sh.
cp -R "$R/." "$SANDBOX/repo"
# spec: shipyard scripts/release-needed.sh --own-code -- the release carrying the declared state must be a tag here, to see what own code changed since it
git -C "$SANDBOX/repo" tag v-test HEAD

ENV_NAMES="$(awk '
  /^      - name: Derive version and release plan/ { instep=1 }
  instep && /^      - name:/ && !/Derive version and release plan/ { exit }
  instep && /^        env:/ { inenv=1; next }
  instep && inenv && /^        run:/ { inenv=0 }
  instep && inenv && /^          [A-Za-z_][A-Za-z0-9_]*:/ { print }
' "$W" | sed -E 's/^ *([A-Za-z_][A-Za-z0-9_]*):.*/\1/')"
[ -n "$ENV_NAMES" ] || fail "could not find the ver step's env: names in $W -- extraction is broken, or the step moved"

awk '
  /^      - name: Derive version and release plan/ { instep=1 }
  instep && /^      - name:/ && !/Derive version and release plan/ { exit }
  instep && /^        run: \|/ { inrun=1; next }
  instep && inrun {
    if ($0 ~ /^          /) { print substr($0, 11) }
    else if ($0 !~ /^[[:space:]]*$/) { exit }
  }
' "$W" > "$SANDBOX/ver-step.sh"
[ -s "$SANDBOX/ver-step.sh" ] || fail "could not extract the ver step's run: text from $W -- extraction is broken, or the step moved"

mkdir -p "$SANDBOX/bin"
# spec: .github/workflows/release.yml -- stands in for `gh` so release-needed.sh's lookup runs
#       against a fixture instead of the network. Fails without GH_TOKEN set (as the real `gh` would
#       refuse or rate-limit unauthenticated), so a mutation that drops GH_TOKEN from the ver step's
#       env: shows up as this scenario's release-needed.sh call failing, not as a silent pass.
cat > "$SANDBOX/bin/gh" <<'FAKEGH'
#!/bin/sh
set -eu
[ "${1:-}" = api ] || { echo "fake-gh: unsupported args: $*" >&2; exit 1; }
[ "${GH_FAKE_FAIL:-0}" != 1 ] || { echo "fake-gh: simulated API failure" >&2; exit 1; }
[ -n "${GH_TOKEN:-}" ] || { echo "fake-gh: authentication required (GH_TOKEN not set)" >&2; exit 1; }
cat "${GH_FAKE_RELEASES:?GH_FAKE_RELEASES not set}"
FAKEGH
chmod +x "$SANDBOX/bin/gh"

# spec: INGREDIENTS.md "Versioning" -- release-version.sh derives N from the sandbox's own tags, so the
#       expected N+1 is asked of it rather than written here, and moves with the next NSS release
EXPECT_FULL="$(cd "$SANDBOX/repo" && sh "$SHIPYARD_SCRIPTS/release-version.sh" --product ca-certs --mode local 2>/dev/null)" \
  || fail "release-version.sh could not derive a local-mode version in the sandbox"
DIGEST="$(cd "$SANDBOX/repo" && sh "$SHIPYARD_SCRIPTS/release-state.sh")"

MATCH_RELEASES="$SANDBOX/releases-match.tsv"
printf 'v-test\tfalse\tMavergreen-State: %s\n' "$DIGEST" > "$MATCH_RELEASES"
NOMATCH_RELEASES="$SANDBOX/releases-nomatch.tsv"
printf 'v-other\tfalse\tMavergreen-State: v1:sha256:%s\n' \
  "0000000000000000000000000000000000000000000000000000000000000000" > "$NOMATCH_RELEASES"

out_field() { sed -n "s/^$2=//p" "$1" | tail -1; }   # $1=GITHUB_OUTPUT file  $2=key

run_ver_step() {  # $1=out-file $2=LOCAL_RELEASE $3=triggering actor $4=GH_TOKEN $5=releases-file $6=GH_FAKE_FAIL
  outfile="$1"; want_local="$2"; want_actor="$3"; want_token="$4"; relfile="$5"; failflag="$6"
  : > "$outfile"
  env_args=""
  for name in $ENV_NAMES; do
    case "$name" in
      LOCAL_RELEASE) env_args="$env_args LOCAL_RELEASE=$want_local" ;;
      GH_TOKEN)      env_args="$env_args GH_TOKEN=$want_token" ;;
    esac
  done
  ( cd "$SANDBOX/repo" && env $env_args \
      PATH="$SANDBOX/bin:$PATH" GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF=refs/heads/main GITHUB_TRIGGERING_ACTOR="$want_actor" GITHUB_REPOSITORY=Mavergreen/ca-certs RUNNER_TEMP="$SANDBOX" \
      GH_FAKE_RELEASES="$relfile" GH_FAKE_FAIL="$failflag" \
      GITHUB_OUTPUT="$outfile" sh "$SANDBOX/ver-step.sh" ) > "$outfile.log" 2>&1
  return $?
}

rcA=0; run_ver_step "$SANDBOX/out-A" false "github-actions[bot]" dummy-token "$MATCH_RELEASES" 0 || rcA=$?
[ "$rcA" -eq 0 ] || fail "a bot dispatch with a release already carrying the digest: the ver step must still succeed, exited $rcA:
$(cat "$SANDBOX/out-A.log")"
[ "$(out_field "$SANDBOX/out-A" publish)" = no ] \
  || fail "a bot dispatch with a release already carrying the digest must NOT publish (got publish=$(out_field "$SANDBOX/out-A" publish)) -- this is the double-cut this gate exists to stop"

rcB=0; run_ver_step "$SANDBOX/out-B" false "github-actions[bot]" dummy-token "$NOMATCH_RELEASES" 0 || rcB=$?
[ "$rcB" -eq 0 ] || fail "a bot dispatch with no release carrying the digest: the ver step must succeed, exited $rcB:
$(cat "$SANDBOX/out-B.log")"
[ "$(out_field "$SANDBOX/out-B" publish)" = yes ] \
  || fail "a bot dispatch with no release carrying the digest must publish (got publish=$(out_field "$SANDBOX/out-B" publish))"
[ "$(out_field "$SANDBOX/out-B" full)" = "$EXPECT_FULL" ] \
  || fail "a bot dispatch must cut local mode (N+1): expected full=$EXPECT_FULL, got $(out_field "$SANDBOX/out-B" full)"

rcC=0; run_ver_step "$SANDBOX/out-C" true someone dummy-token "$MATCH_RELEASES" 0 || rcC=$?
[ "$rcC" -eq 0 ] || fail "a human local_release=true dispatch must succeed, exited $rcC:
$(cat "$SANDBOX/out-C.log")"
[ "$(out_field "$SANDBOX/out-C" publish)" = yes ] \
  || fail "a human local_release=true dispatch must stay ungated even when a release already carries the digest (got publish=$(out_field "$SANDBOX/out-C" publish))"

rcD=0; run_ver_step "$SANDBOX/out-D" false "github-actions[bot]" dummy-token "$NOMATCH_RELEASES" 1 || rcD=$?
[ "$rcD" -ne 0 ] || fail "a bot dispatch with a failing release lookup must fail the ver step, not silently continue and publish"

echo "release-workflow: ok"
