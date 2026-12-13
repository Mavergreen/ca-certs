# ca-certs-compile

The compiler's command line, test-only flags and environment hooks. Consumers need none of this, except
`--uid` for the freshness check (rule 7 of `tests/trust-cases/CONSUMER.md`).

    ca-certs-compile [--uid N] [--out DIR]

This is production mode: it reads Security.framework and the per-user trust plists, and writes
`DIR/system/current/` or, with `--uid`, `DIR/uid/N/current/`. `--out` defaults to
`/usr/local/mavergreen/ca-certs/var/trust`. Run with `--out`, it publishes nowhere else.

Portable mode runs on any host, for tests. It starts when any of `--entries`, `--admin-plist` or
`--user-plist` is given, and then needs `--bundle`, `--distrust`, `--blocked` and `--out`:

| Flag | Meaning |
|---|---|
| `--entries FILE` | Trust settings in the table's `entry=` syntax, instead of the keychain. |
| `--admin-plist FILE`, `--admin-certs DIR` | An admin trust-settings plist, and a directory of candidate DER files. They go together. |
| `--user-plist FILE`, `--user-certs DIR` | A user's plist and candidates, for `--uid`. They go together. |
| `--uid N` | Write `uid/N/` instead of `system/`. |
| `--bundle PATH`, `--distrust DIR`, `--blocked DIR` | The inputs production reads from the installed tree. |
| `--inputs-prefix /FROM=/TO` | Name an input under `/FROM` as `/TO` in `inputs`, so a staged tree can name its files as installed. |
| `--contract-tree TREE` | Publish `TREE`'s contract bundle and receipt as production does. |

Production mode takes only `--uid` and `--out`. It rejects `--bundle`, `--distrust`, `--blocked`,
`--inputs-prefix` and `--contract-tree`.

Environment:
- `CA_CERTS_COMPILE_DEBUG=1`: print what is normally silent, such as a domain that failed to enumerate
  and one line per admin trust-settings entry. Stderr is otherwise empty, except for a present but
  malformed shipped bundle or a voided domain, which each give one line.
- `CA_CERTS_TRUST_SETTINGS_DIR`: a test hook. Production mode reads the per-user plists from this
  directory instead of `/Library/Security/Trust Settings`.
- `CA_CERTS_COMPILE`: a test seam of `ca-certs-apply`, not of the compiler. It names a compiler that this host
  runs in place of `libexec/ca-certs-compile`, in portable mode on the tree, with the admin domain read
  through the `security` export.
- `CA_CERTS_TREE`: a test hook. Production mode reads its inputs from, and by default
  writes to, this tree instead of `/usr/local/mavergreen/ca-certs`. With `--out`, the tree supplies only
  the inputs.
