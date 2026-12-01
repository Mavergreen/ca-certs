name: release

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  workflow_dispatch:
    inputs:
      local_release:
        description: "Cut -mavericks.(N+1) for the current NSS release"
        type: boolean
        default: false
      reconcile:
        description: "Set by the nightly reconcile backstop"
        type: boolean
        default: false

permissions:
  contents: write

concurrency:
  group: >-
    release-${{ github.event_name == 'pull_request'
                && github.ref || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

jobs:
  ver:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    outputs:
      full: ${{ steps.ver.outputs.full }}
      release: ${{ steps.ver.outputs.release }}
      publish: ${{ steps.ver.outputs.publish }}
      mode: ${{ steps.ver.outputs.mode }}
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Install shipyard
        uses: Mavergreen/shipyard/.github/actions/install@v1

      - name: Derive version and release plan
        id: ver
        env:
          LOCAL_RELEASE: ${{ inputs.local_release }}
          RECONCILE: ${{ inputs.reconcile }}
          GH_TOKEN: ${{ github.token }}
        run: |
          set -eu
          # spec: tests/release-workflow.sh -- release-mode.sh's contract only recognizes
          #       LOCAL_RELEASE/GITHUB_EVENT_NAME (tests/release-mode-test.sh); a reconcile=true
          #       dispatch must cut the same N+1 a human local_release=true dispatch would, so feed
          #       it the LOCAL_RELEASE=true its contract already understands rather than teach it a
          #       second, competing input.
          effective_local_release="$LOCAL_RELEASE"
          [ "$RECONCILE" = true ] && effective_local_release=true
          mode="$(LOCAL_RELEASE="$effective_local_release" sh "$SHIPYARD_SCRIPTS/release-mode.sh")"
          full="$(sh "$SHIPYARD_SCRIPTS/release-version.sh" --product ca-certs --mode "$mode")"
          [ -n "$full" ] || { echo "::error::no version derived"; exit 1; }
          # spec: INGREDIENTS.md "Versioning" -- auto mode names the existing -mavericks.N once an NSS
          #       release has shipped, so it publishes only a new NSS release; local mode is always N+1
          rel=yes
          if [ "$mode" != local ] && git rev-parse -q --verify "refs/tags/$full" >/dev/null; then rel=no; fi
          case "$GITHUB_EVENT_NAME" in
            push) [ "$GITHUB_REF" = refs/heads/main ] || rel=no ;;
            workflow_dispatch) : ;;
            *) rel=no ;;
          esac
          # spec: tests/release-workflow.sh -- a reconcile=true dispatch always lands in local mode
          #       above, so without this gate it would always cut N+1 even when a push-triggered
          #       release already published the exact declared state, double-cutting a release. A
          #       human local_release=true dispatch stays ungated: choosing that by hand IS the
          #       decision to publish.
          if [ "$rel" = yes ] && [ "$RECONCILE" = true ]; then
            digest="$(sh "$SHIPYARD_SCRIPTS/release-state.sh")"
            answer="$(sh "$SHIPYARD_SCRIPTS/release-needed.sh" --digest "$digest" --version "$full")"
            case "$answer" in
              PUBLISH) : ;;
              *) rel=no ;;
            esac
          fi
          publish=false; [ "$rel" = yes ] && publish=true
          { echo "full=$full"; echo "release=$rel"; echo "publish=$publish"; echo "mode=$mode"; } >> "$GITHUB_OUTPUT"

  # spec: shipyard conventions check 40c -- the derived version, its notes and the commit are checked on
  #       Linux, before a macOS runner or the publish spends anything
  version-check:
    needs: ver
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Install shipyard
        uses: Mavergreen/shipyard/.github/actions/install@v1

      - name: Check the release version
        env:
          VER: ${{ needs.ver.outputs.full }}
          MODE: ${{ needs.ver.outputs.mode }}
          PUBLISHING: ${{ needs.ver.outputs.release }}
        run: |
          set -eu
          sh "$SHIPYARD_SCRIPTS/check-release-version.sh" --product ca-certs --version "$VER" --sha "$GITHUB_SHA" \
            --publishing "$PUBLISHING" --mode "$MODE"

  build:
    needs: [ver, version-check]
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      - name: Install shipyard
        uses: Mavergreen/shipyard/.github/actions/install@v1

      - name: Record the pre-build tree
        run: sh "$SHIPYARD_SCRIPTS/assert-tree-clean.sh" --record

      - name: Stage release artifacts out of tree
        run: echo "DIST=$RUNNER_TEMP/dist" >> "$GITHUB_ENV"

      - name: Write the derived version
        env:
          VER: ${{ needs.ver.outputs.full }}
        run: |
          set -eu
          sh build/derive-upstream-version.sh >/dev/null
          printf '%s\n' "$VER" > VERSION

      - name: Build the trust data
        run: sh build/build-bundle.sh

      - name: Select the pinned Mach-O readers
        run: |
          set -eu
          cl="$(sh "$SHIPYARD_SCRIPTS/fetch_clang22.sh" "$SHIPYARD_SCRIPTS/../components/clang22")"
          { echo "LIPO=$cl/bin/llvm-lipo"; echo "OTOOL=$cl/bin/llvm-otool";
            echo "NM=$cl/bin/llvm-nm"; echo "STRINGS=$cl/bin/llvm-strings"; } >> "$GITHUB_ENV"

      - name: Build the universal updater
        run: |
          set -eu
          app="$(basename "$(sh "$SHIPYARD_SCRIPTS/product-name.sh" updater-app ca-certs)")"
          exe="$RUNNER_TEMP/$app/Contents/MacOS/${app%.app}"
          sh build/build-updater.sh "$RUNNER_TEMP/$app"
          . "$SHIPYARD_SCRIPTS/lib/mach-nm.sh"
          LIPO="$(shipyard_mach_tool lipo)"
          archs="$("$LIPO" -info "$exe")"
          case "$archs" in *x86_64*arm64*|*arm64*x86_64*) ;; *) echo "::error::updater is not universal: $archs"; exit 1;; esac

      - name: Package
        env:
          VER: ${{ needs.ver.outputs.full }}
        run: |
          set -eu
          app="$(basename "$(sh "$SHIPYARD_SCRIPTS/product-name.sh" updater-app ca-certs)")"
          sh build/package-pkg.sh --version "$VER" \
            --updater "$RUNNER_TEMP/$app" --out "$DIST"
          sh "$SHIPYARD_SCRIPTS/assert_pkg_installs_in_place.sh" "$DIST/ca-certs-$VER.pkg"

      - name: Every portable repo test runs on Linux
        run: sh "$SHIPYARD_SCRIPTS/run-repo-tests.sh" --strict-host

      - name: Generate release notes
        if: needs.ver.outputs.release == 'yes'
        env:
          GH_TOKEN: ${{ github.token }}
          VER: ${{ needs.ver.outputs.full }}
          TAG: ${{ needs.ver.outputs.full }}
        run: |
          set -eu
          sh "$SHIPYARD_SCRIPTS/release-notes.sh" --tag "$TAG" --version "$VER" \
            --product "CA Certificates" --min-os 10.9.5 --out "$DIST/RELEASE_NOTES.md"
          prev="$(sh "$SHIPYARD_SCRIPTS/previous-release-tag.sh" "$TAG")"
          if [ -n "$prev" ]; then
            gh release download "$prev" -p roots.txt -D "$RUNNER_TEMP/prev" \
              || { echo "::error::$prev has no roots.txt to compare with"; exit 1; }
            sh build/roots-notes.sh --append "$DIST/RELEASE_NOTES.md" "$DIST/roots.txt" "$RUNNER_TEMP/prev/roots.txt"
          else
            sh build/roots-notes.sh --append "$DIST/RELEASE_NOTES.md" "$DIST/roots.txt"
          fi
          digest="$(sh "$SHIPYARD_SCRIPTS/release-state.sh")"
          sh "$SHIPYARD_SCRIPTS/release-state-record.sh" --notes-file "$DIST/RELEASE_NOTES.md" --digest "$digest"

      - name: Sign the pkg and write the feed
        if: needs.ver.outputs.release == 'yes'
        env:
          SPARKLE_PRIVATE_KEY: ${{ secrets.SPARKLE_PRIVATE_KEY }}
          GH_TOKEN: ${{ github.token }}
          VER: ${{ needs.ver.outputs.full }}
          TAG: ${{ needs.ver.outputs.full }}
        run: |
          set -eu
          printenv SPARKLE_PRIVATE_KEY | grep -q . || { echo "::error::SPARKLE_PRIVATE_KEY secret not set"; exit 1; }
          PKG="$DIST/ca-certs-$VER.pkg"
          sh "$SHIPYARD_SCRIPTS/sign_and_appcast.sh" --product ca-certs --feed-dir "$DIST" \
            --channel-title "CA Certificates for Mavericks" --version "$VER" \
            --pkg-url "https://github.com/${GITHUB_REPOSITORY}/releases/download/$TAG/$(basename "$PKG")" \
            --notes-file "$DIST/RELEASE_NOTES.md" --pkg "$PKG" --min-os 10.9.5

      - name: Artifact conformance
        env:
          REL: ${{ needs.ver.outputs.release }}
          VER: ${{ needs.ver.outputs.full }}
        run: |
          set -eu
          . "$SHIPYARD_SCRIPTS/lib/mach-nm.sh"
          LIPO="$(shipyard_mach_tool lipo)"; OTOOL="$(shipyard_mach_tool otool)"
          NM="$(shipyard_mach_tool nm)"; STRINGS="$(shipyard_mach_tool strings)"
          export LIPO OTOOL NM STRINGS
          if [ "$REL" != yes ]; then
            sh "$SHIPYARD_SCRIPTS/stand-in-feeds.sh" "$DIST" "$VER"
          fi
          sh "$SHIPYARD_SCRIPTS/artifact-facts.sh" "$DIST" "$VER" \
            | sh "$SHIPYARD_SCRIPTS/check-artifact-conformance.sh"

      - name: Assert the feed upgrades installed clients
        if: needs.ver.outputs.release == 'yes'
        env:
          VER: ${{ needs.ver.outputs.full }}
        run: sh "$SHIPYARD_SCRIPTS/assert_appcast_upgradeable.sh" --appcast "$DIST/ca-certs.xml" --version "$VER"

      - name: The build must not have written into the source tree
        run: sh "$SHIPYARD_SCRIPTS/assert-tree-clean.sh"

      - uses: actions/upload-artifact@v7
        with:
          name: ca-certs-dist
          path: ${{ env.DIST }}/*

  # spec: tests/acceptance-onbox.sh -- the pkg, installed the way a user installs it, on a real
  #       10.9.5 guest (Mavergreen/mavericks-vm): every root's TLS verdict while installed, an
  #       upgrade from the latest published release, a reinstall, and an uninstall that restores
  #       the trust store exactly. A skip (77) fails here: this job exists so that it runs. publish
  #       waits for it. A fork's pull request gets no secrets, so cannot boot the guest, and never
  #       publishes: it skips this.
  on-mavericks:
    needs: [build]
    if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    timeout-minutes: 90
    permissions:
      contents: read
      packages: write
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: actions/download-artifact@v8
        with:
          name: ca-certs-dist
          path: dist
      - name: The latest published release, to upgrade from
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -eu
          mkdir -p previous
          tag="$(gh release list --repo "$GITHUB_REPOSITORY" --exclude-drafts --limit 1 \
            --json tagName --jq '.[0].tagName // empty')"
          if [ -n "$tag" ]; then
            gh release download "$tag" --repo "$GITHUB_REPOSITORY" --pattern 'ca-certs-*.pkg' --dir previous
          fi
      - uses: Mavergreen/mavericks-vm@v1
        with:
          image-key: ${{ secrets.MAVERICKS_VM_KEY }}
          copyback: false
          debug-on-error: true
          sync-time: true
          run: |
            pkg="$(ls dist/ca-certs-*.pkg)"
            prev="$(ls previous/ca-certs-*.pkg 2>/dev/null || :)"
            status=0
            if [ -n "$prev" ]; then
              CA_CERTS_ONBOX=1 sh tests/acceptance-onbox.sh "$pkg" "$prev" || status=$?
            else
              CA_CERTS_ONBOX=1 sh tests/acceptance-onbox.sh "$pkg" || status=$?
            fi
            [ "$status" -eq 0 ] || { echo "acceptance-onbox.sh exited $status (77 is a skip, a failure here)"; exit 1; }

  # spec: tests/acceptance-onbox.sh, docs/TRUST-POLICY.md #10 -- the same acceptance on the newest
  #       macOS, Apple Silicon and Intel, where the product installs the bundle and changes no
  #       trust settings: the trust store unchanged throughout, the updater native to the
  #       hardware, an upgrade from the latest published release, and an uninstall that leaves
  #       nothing. The step checks the runner's hardware, since a label has landed on the wrong
  #       one before. Drop the Intel leg when GitHub retires macos-26-intel.
  on-macos:
    needs: [build]
    name: on-macos (${{ matrix.runner }})
    strategy:
      fail-fast: false
      matrix:
        include:
          - runner: macos-26
            arm64: '1'
          - runner: macos-26-intel
            arm64: '0'
    runs-on: ${{ matrix.runner }}
    timeout-minutes: 15
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: actions/download-artifact@v8
        with:
          name: ca-certs-dist
          path: dist
      - name: The latest published release, to upgrade from
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -eu
          mkdir -p previous
          tag="$(gh release list --repo "$GITHUB_REPOSITORY" --exclude-drafts --limit 1 \
            --json tagName --jq '.[0].tagName // empty')"
          if [ -n "$tag" ]; then
            gh release download "$tag" --repo "$GITHUB_REPOSITORY" --pattern 'ca-certs-*.pkg' --dir previous
          fi
      # platform: Apple-tool oracles stay on Intel; portable build/package/tests run in build on Linux.
      - name: Install shipyard for Apple-tool oracles
        if: matrix.arm64 == '0'
        uses: Mavergreen/shipyard/.github/actions/install@v1

      - name: Check AquaTransport's root list against the pinned download
        if: matrix.arm64 == '0'
        run: sh build/aquatransport-roots.sh --check aquatransport-roots.txt "$(sh build/fetch-aquatransport.sh)"

      - name: macOS repo tests and Apple package oracle
        if: matrix.arm64 == '0'
        env:
          DIST: ${{ github.workspace }}/dist
        run: |
          set -eu
          for test in tests/*.sh; do
            grep -q '^# platform: macOS-only' "$test" || continue
            # spec: tests/acceptance-onbox.sh -- installed-system tests run below and in the Mavericks VM.
            case "$test" in tests/acceptance-onbox.sh|tests/aquatransport-withdrawn-onbox.sh) continue ;; esac
            sh "$test"
          done

      - name: Acceptance on this runner's macOS
        env:
          WANT_ARM64: ${{ matrix.arm64 }}
        run: |
          set -eu
          got="$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)"
          [ "$got" = "$WANT_ARM64" ] || { echo "::error::hw.optional.arm64 is $got, want $WANT_ARM64: this runner is not the hardware its leg tests"; exit 1; }
          pkg="$(ls dist/ca-certs-*.pkg)"
          prev="$(ls previous/ca-certs-*.pkg 2>/dev/null || :)"
          status=0
          if [ -n "$prev" ]; then
            CA_CERTS_ONBOX=1 sh tests/acceptance-onbox.sh "$pkg" "$prev" || status=$?
          else
            CA_CERTS_ONBOX=1 sh tests/acceptance-onbox.sh "$pkg" || status=$?
          fi
          [ "$status" -eq 0 ] || { echo "acceptance-onbox.sh exited $status (77 is a skip, a failure here)"; exit 1; }

  scan:
    needs: [ver, build]
    if: always() && (needs.ver.outputs.publish == 'true')
    permissions:
      actions: read
      contents: read
    uses: Mavergreen/shipyard/.github/workflows/scan-for-key.yml@v1
    with:
      artifact: ca-certs-dist
    secrets:
      SPARKLE_PRIVATE_KEY: ${{ secrets.SPARKLE_PRIVATE_KEY }}

  publish:
    needs: [ver, version-check, build, scan, on-mavericks, on-macos]
    if: needs.ver.outputs.publish == 'true'
    permissions:
      contents: write
    uses: Mavergreen/shipyard/.github/workflows/publish-release.yml@v1
    with:
      version: ${{ needs.ver.outputs.full }}
      product: ca-certs
      release-mode: ${{ needs.ver.outputs.mode }}
      artifact: ca-certs-dist
