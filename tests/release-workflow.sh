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

scenario "the ver step forces rel=no unless this run is a push to refs/heads/main or a workflow_dispatch"
grep -q "refs/heads/main" "$W" || fail "the ver step must check GITHUB_REF against refs/heads/main"
grep -qE '^[[:space:]]*workflow_dispatch\) : ;;' "$W" || fail "the ver step's guard must leave rel alone for workflow_dispatch"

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

scenario "the ver step gates rel=no on release-needed.sh only for the reconcile path, not for local_release"
grep -q 'release-needed.sh' "$W" || fail "the ver step must call release-needed.sh"
# spec: .github/workflows/release.yml -- the nearest 'if [' line above the release-needed.sh call
#       is the one that actually guards it; it must test both rel and RECONCILE, so a plain
#       local_release=true dispatch (RECONCILE=false) never reaches release-needed.sh and is never
#       gated by it.
GUARD_IF="$(awk '/release-needed\.sh/{print lastif; exit} /if \[/{lastif=$0}' "$W")"
[ -n "$GUARD_IF" ] || fail "release-needed.sh must be called inside an if [ ... ]; then block"
printf '%s\n' "$GUARD_IF" | grep -q 'RECONCILE' \
  || fail "the if guarding release-needed.sh must test RECONCILE, not just rel -- otherwise a human local_release=true dispatch is gated by it too: $GUARD_IF"
printf '%s\n' "$GUARD_IF" | grep -q 'rel' \
  || fail "the if guarding release-needed.sh must also test rel=yes -- no point asking release-needed.sh about a run that already won't publish: $GUARD_IF"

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
printf '%s\n' "$SMOKE" | grep -q 'mavergreen-trust 1' || fail "modern-smoke must check the format line"
printf '%s\n' "$SMOKE" | grep -q 'openssl x509' || fail "modern-smoke must parse every anchor certificate"
# spec: payload/libexec/ca-certs-lib.sh ca_compile -- the postinstall and the daemon's RunAtLoad compile too, so which build is current is not the smoke's to know
if printf '%s\n' "$SMOKE" | grep -q 'build-[01]'; then fail "modern-smoke must not assume which build is current: the postinstall and RunAtLoad compile before it does"; fi
printf '%s\n' "$SMOKE" | grep -qF 'build-[0-9]*' || fail "modern-smoke must check that current names a build-<n>"
printf '%s\n' "$SMOKE" | grep -qF '[ -d "$b" ]' || fail "modern-smoke must check that the build current names exists"
printf '%s\n' "$SMOKE" | tail -n 2 | head -n 1 | grep -qxF 'sudo /usr/local/bin/mavergreen uninstall ca-certs' \
  || fail "modern-smoke must uninstall after the checks, whatever they found, so the runner is left as it was"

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

mkdir -p "$ONB/bin"
cat > "$ONB/bin/sysctl" <<'FAKESYSCTL'
#!/bin/sh
[ "$*" = "-n hw.optional.arm64" ] || { echo "fake-sysctl: unsupported: $*" >&2; exit 1; }
[ -n "${FAKE_ARM64:-}" ] || { echo "sysctl: unknown oid 'hw.optional.arm64'" >&2; exit 1; }
echo "$FAKE_ARM64"
FAKESYSCTL
chmod +x "$ONB/bin/sysctl"
acceptance() {  # $1=step script; $2=stub exit status; $3=1 to stage a previous pkg; $4=hw.optional.arm64 ('' = no such oid); $5=WANT_ARM64
  rm -rf "$ONB/g"; mkdir -p "$ONB/g/dist" "$ONB/g/tests" "$ONB/g/previous"
  : > "$ONB/g/dist/ca-certs-9.9.9-mavericks.2.pkg"; : > "$ONB/g/dist/roots.txt"; : > "$ONB/g/dist/ca-certs.xml"
  [ "$3" != 1 ] || : > "$ONB/g/previous/ca-certs-9.9.9-mavericks.1.pkg"
  printf '#!/bin/sh\nprintf "%%s|%%s\\n" "${CA_CERTS_ONBOX:-}" "$*" > "%s/g/args"\nexit %s\n' "$ONB" "$2" > "$ONB/g/tests/acceptance-onbox.sh"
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

scenario "the ver step, actually run: reconcile gates on release-needed.sh, local_release stays ungated, a failing lookup fails the step"
# spec: .github/workflows/release.yml -- the scenario above only greps the guarding `if` line's
#       text, so a mutation that leaves that text alone but breaks its EFFECT (a `case` arm that
#       stops forcing rel=no, `|| true` swallowing a release-needed.sh failure, the gate relocated
#       after publish= is computed, the reconcile-to-local-mode line deleted, GH_TOKEN dropped from
#       the step's env:) still passes it. This scenario instead EXTRACTS the step's own env: names
#       and run: text and executes them, so it fails on the effect, not just the wording.
if [ -z "${SHIPYARD_SCRIPTS:-}" ] || [ ! -x "$SHIPYARD_SCRIPTS/release-state.sh" ] \
   || [ ! -x "$SHIPYARD_SCRIPTS/release-needed.sh" ] || [ ! -x "$SHIPYARD_SCRIPTS/release-mode.sh" ]; then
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

run_ver_step() {  # $1=out-file $2=LOCAL_RELEASE $3=RECONCILE $4=GH_TOKEN $5=releases-file $6=GH_FAKE_FAIL
  outfile="$1"; want_local="$2"; want_reconcile="$3"; want_token="$4"; relfile="$5"; failflag="$6"
  : > "$outfile"
  env_args=""
  for name in $ENV_NAMES; do
    case "$name" in
      LOCAL_RELEASE) env_args="$env_args LOCAL_RELEASE=$want_local" ;;
      RECONCILE)     env_args="$env_args RECONCILE=$want_reconcile" ;;
      GH_TOKEN)      env_args="$env_args GH_TOKEN=$want_token" ;;
    esac
  done
  ( cd "$SANDBOX/repo" && env $env_args \
      PATH="$SANDBOX/bin:$PATH" GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF=refs/heads/main \
      GH_FAKE_RELEASES="$relfile" GH_FAKE_FAIL="$failflag" \
      GITHUB_OUTPUT="$outfile" sh "$SANDBOX/ver-step.sh" ) > "$outfile.log" 2>&1
  return $?
}

rcA=0; run_ver_step "$SANDBOX/out-A" false true dummy-token "$MATCH_RELEASES" 0 || rcA=$?
[ "$rcA" -eq 0 ] || fail "reconcile=true with a release already carrying the digest: the ver step must still succeed, exited $rcA:
$(cat "$SANDBOX/out-A.log")"
[ "$(out_field "$SANDBOX/out-A" publish)" = no ] \
  || fail "reconcile=true with a release already carrying the digest must NOT publish (got publish=$(out_field "$SANDBOX/out-A" publish)) -- this is the double-cut this gate exists to stop"

rcB=0; run_ver_step "$SANDBOX/out-B" false true dummy-token "$NOMATCH_RELEASES" 0 || rcB=$?
[ "$rcB" -eq 0 ] || fail "reconcile=true with no release carrying the digest: the ver step must succeed, exited $rcB:
$(cat "$SANDBOX/out-B.log")"
[ "$(out_field "$SANDBOX/out-B" publish)" = yes ] \
  || fail "reconcile=true with no release carrying the digest must publish (got publish=$(out_field "$SANDBOX/out-B" publish))"
[ "$(out_field "$SANDBOX/out-B" full)" = "$EXPECT_FULL" ] \
  || fail "reconcile=true must still cut local mode (N+1): expected full=$EXPECT_FULL, got $(out_field "$SANDBOX/out-B" full)"

rcC=0; run_ver_step "$SANDBOX/out-C" true false dummy-token "$MATCH_RELEASES" 0 || rcC=$?
[ "$rcC" -eq 0 ] || fail "a human local_release=true dispatch must succeed, exited $rcC:
$(cat "$SANDBOX/out-C.log")"
[ "$(out_field "$SANDBOX/out-C" publish)" = yes ] \
  || fail "a human local_release=true dispatch must stay ungated even when a release already carries the digest (got publish=$(out_field "$SANDBOX/out-C" publish))"

rcD=0; run_ver_step "$SANDBOX/out-D" false true dummy-token "$NOMATCH_RELEASES" 1 || rcD=$?
[ "$rcD" -ne 0 ] || fail "reconcile=true with a failing release-needed.sh lookup must fail the ver step, not silently continue and publish"

echo "release-workflow: ok"
