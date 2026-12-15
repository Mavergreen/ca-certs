# ca-certs-compile

The compiler's command line, test-only flags and environment hooks. Consumers need none of this: they
never run the compiler (rule 7 of `trust-cases/CONSUMER.md`).

    ca-certs-compile [--uid N] [--out DIR]

This is production mode, which runs only on macOS: it reads Security.framework and the per-user
trust plists, and writes
`DIR/system/current/` or, with `--uid`, `DIR/uid/N/current/`. `--out` defaults to
`/usr/local/mavergreen/ca-certs/var/trust`. Run with `--out`, it publishes nowhere else. It runs as root,
under a 120-second watchdog: a run that outlives it writes one stderr line and exits 1, publishing
nothing more. A user plist that can't be read for any reason but `ENOENT` (or, not as root, `EACCES`),
or that isn't a regular file, fails the run the same way, and that user's previous build stays current.
System output comes first. Then each user's output is compiled in a separate run of the program (`--out
DIR --uid N`). That run gets 20 seconds, or the watchdog's remaining time minus 10 seconds if that is
less, so the removal of users without settings still runs. A user's run that takes longer is stopped
with one stderr line naming the uid. Its unfinished build and keychain copies are removed, so the
user's previous build stays current, and the run exits 1 and goes on to the next user. Once too
little time is left, one stderr line names the users not compiled, and their outputs stay as they
were. Users are taken in an order that starts at a different place with each system build, so no
user is always last.
A user's keychains are read from copies in `DIR/.tmp-keychains`, made and removed under the output
lock; each run first removes any a killed run left. Each user's keychains share one budget (a user has a
handful of keychains, a few MB each, holding tens of certificates):
- at most 256 `*.keychain` names are considered, in the directory's order, before any is sorted or
  opened; past that, one stderr line;
- a second name for a file already read (a hard link) is skipped;
- a keychain over 64 MiB is not read, and one stderr line names the first such file;
- at most 32 files and 64 MiB are read in all; past that, one stderr line names the first keychain
  not read, and the rest are skipped;
- at most 1024 certificates are taken in all; past that, one stderr line names the user, and the
  rest are skipped.

When the copies can't be made, that user's keychains are not read, with one stderr line.
Production mode takes only an absolute `--out` and `CA_CERTS_TREE`: a relative one is one stderr line
and exit 1.
The LaunchDaemon sends stderr to `var/log/ca-certs-compile.log` in the installed tree. When a run's
stderr is that file and it has grown past 1 MiB, the run first cuts it to its last 64 KiB, whole
lines only.

    ca-certs-compile --standalone

Standalone mode compiles the invoking user's trust inside an unpacked archive, without root. It
takes no other argument (exit 2 otherwise). Its tree is the parent of the directory the program is
in (`libexec/` in the archive), found from the program's own path with every symlink resolved, so a
path with a space or a symlinked parent directory is fine. It never falls back to the installed tree.
It reads:
- the system domain from the tree's Mavericks fixture, `share/ca-certs/mavericks-109-roots/`: its
  certificates as the system roots, and its `SystemTrustSettings.plist` as the system domain's
  records. It never reads the host's system keychain or system trust settings;
- the admin domain and the invoking user's domain from Security.framework, with candidates as
  production's per-user run has them: the user's keychains (the same caps), then the admin domain's
  certificates, the fixture's roots, the bundle, distrust and blocked;
- the bundle, `distrust/` and `blocked/` from the tree's `share/ca-certs/`.

It writes only `var/trust/uid/<uid>/current/` for the invoking user's uid, under the tree's output lock,
with the same rename publication as production, and the same 120-second watchdog. It does not touch
`var/trust/system/`, the store the archive ships. Its `inputs` name the tree's files relative to the
tree. It always writes the user's output, with or without user settings, because the admin domain
applies to it too.
It exits 0 on success and 1, with one stderr line, on any failure:
- run as root (root uses the installed product);
- a tree that breaks openssl35's rule. The tree, `share/`, `share/ca-certs/`, the fixture and its
  `certs/` and `SystemTrustSettings.plist`, and the program's directory must exist. Its
  `ca-certificates.crt`, `distrust/`, `blocked/`, `var/`, `var/trust/`, `var/trust/uid/` and
  `var/trust/uid/<uid>/` may be missing. Each that exists must be a real directory (or a regular
  file) and not a symlink, owned by root or by the invoking user, and neither group- nor
  world-writable. An archive unpacked under umask 002 fails this, and nothing is written;
- an admin or user trust-settings read that fails for any reason but "no trust settings", or an
  admin certificate that can't be read. With a test hook, that includes a hook file that is missing
  or unreadable. Publishing without that domain's Denies would fail open, so `current` stays as it
  was. Production mode skips such a domain instead;
- any other read or write that fails.

Off macOS, the mode runs only with all four `CA_CERTS_STANDALONE_*` test hooks below set. Without
them it exits 1 with one stderr line saying it is not available in this build.

Portable mode runs on any host, for tests. It starts when any of `--entries`, `--admin-plist`,
`--system-plist` or `--user-plist` is given, and then needs `--bundle`, `--distrust`, `--blocked` and `--out`:

| Flag | Meaning |
|---|---|
| `--entries FILE` | Trust settings in the table's `entry=` syntax, instead of the keychain. |
| `--admin-plist FILE`, `--admin-certs DIR` | An admin trust-settings plist, and a directory of candidate DER files. They go together. |
| `--system-plist FILE`, `--system-certs DIR` | The system domain's own trust-settings plist (as `SystemTrustSettings.plist`), and its candidates. They go together. `--entries`' `system` entries stay the root store. |
| `--user-plist FILE`, `--user-certs DIR` | A user's plist and candidates, for `--uid`. They go together. |
| `--uid N` | Write `uid/N/` instead of `system/`. |
| `--bundle PATH`, `--distrust DIR`, `--blocked DIR` | The inputs production reads from the installed tree. |
| `--inputs-prefix /FROM=/TO` | Name an input under `/FROM` as `/TO` in `inputs`, so a staged tree can name its files as installed. |
| `--contract-tree TREE` | Publish `TREE`'s contract bundle and receipt as production does. |

Production mode takes only `--uid` and `--out`. It rejects `--bundle`, `--distrust`, `--blocked`,
`--inputs-prefix` and `--contract-tree`.

Environment:
- `CA_CERTS_COMPILE_DEBUG=1`: print what is normally silent, such as a domain that failed to enumerate,
  one line per admin trust-settings entry, a contract bundle kept because the build has no bundle
  anchors, and each test hook below that is set. Stderr is otherwise empty, except for a present but
  malformed shipped bundle, a voided domain, or an old build that couldn't be removed after a
  publish, which each give one line. A voided domain's line names the first failing check in the
  file's order; Apple checks the records in its own dictionary order, so where several records are
  bad it may meet another first. The domain is void either way.
- `CA_CERTS_TRUST_SETTINGS_DIR`: a test hook. Production mode reads the per-user plists from this
  directory instead of `/Library/Security/Trust Settings`.
- `CA_CERTS_COMPILE_SLOW_UID`: a test hook, a comma-separated list of uids. Each one's run in
  production mode hangs while holding a keychain copy, so it is stopped at its time limit.
- `CA_CERTS_COMPILE_WATCHDOG`: a test hook. Production mode's watchdog uses this many seconds
  instead of 120 (fewer only).
- `CA_CERTS_USER_HOME`: a test hook. Production mode reads the user's keychains below this
  directory instead of the user's home.
- `CA_CERTS_COMPILE`: a test seam of `ca-certs-apply`, not of the compiler. It names a compiler that this host
  runs in place of `libexec/ca-certs-compile`, in portable mode on the tree, with the admin domain read
  through the `security` export.
- `CA_CERTS_COMPILE_HANG_AFTER=<file>`: a test hook. The writer hangs once it has written that file of
  a build (for example `inputs`), holding the output lock, for a test to kill it there.
  `CA_CERTS_COMPILE_FAIL_AFTER=<file>` stops there instead, without publishing.
- `CA_CERTS_STANDALONE_ADMIN_PLIST`, `CA_CERTS_STANDALONE_ADMIN_CERTS`: test hooks, set together. In
  standalone mode, an admin trust-settings plist and a directory of candidate certificates, read as
  `--admin-plist` and `--admin-certs` are, stand in for Security.framework's admin domain.
- `CA_CERTS_STANDALONE_USER_PLIST`, `CA_CERTS_STANDALONE_USER_CERTS`: test hooks, set together. In
  standalone mode, the user's trust-settings plist and candidate certificates stand in for
  Security.framework's user domain and the user's keychains.
- `CA_CERTS_TREE`: a test hook. Production mode reads its inputs from, and by default
  writes to, this tree instead of `/usr/local/mavergreen/ca-certs`. With `--out`, the tree supplies only
  the inputs.
