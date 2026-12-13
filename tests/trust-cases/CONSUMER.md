# The consumer contract

This is what every Mavergreen product that makes TLS connections does with the trust ca-certs
compiles. It ships as `share/ca-certs/trust-cases/CONSUMER.md`, with the consumer table that pins it.

1. **Which directory.** `var/trust/uid/<getuid()>/current/` if it exists, else `var/trust/system/current/`. Root,
   daemons and processes with no home directory get the system output.
2. **Read `format` first.** Refuse any first line other than `mavergreen-trust 1`.
3. **Read `deny` before the anchors.** Missing, unreadable or malformed means: trust nothing, write one stderr line
   naming the path, and fail verification.
4. **Anchors:** `keychain-anchors.pem` ∪ `bundle-anchors.pem`. A non-self-signed anchor is trusted where it sits
   (OpenSSL: trusted-at-depth, without `-partial_chain`).
5. **Veto:** reject any verification where any certificate's SHA-256 or SHA-1 is in `deny`. This includes the
   leaf, intermediates, the anchor, DANE-EE matches and pinned keys.
6. **Without ca-certs** (no `var/trust/`): the product's upstream behaviour, with one stderr line saying that
   ca-certs is missing.
7. **Optional freshness check.** Compare `inputs` with the file status of the inputs. If they differ, run
   `/usr/local/mavergreen/ca-certs/libexec/ca-certs-compile --uid <uid>` once, wait for it, and re-read.

The contract is versioned by `format`. Any change to the rules above bumps it.

All paths above are under `/usr/local/mavergreen/ca-certs`.

## Also true of every consumer

- **A voided domain is invisible.** When a trust-settings record is malformed, the compiler ignores that
  whole domain, as 10.9 does. It writes one stderr line naming the file, still publishes, and exits 0. A
  consumer sees only the outputs, and needs no handling for it.
- **A store that can't be read fails closed.** When the process can't read the config or the trust
  outputs (an App Sandbox that denies the read, with `EPERM`), it still starts, and verification
  fails. There is no fallback bundle and no skipped `deny`. Consumer row `055-outputs-unreadable` pins this.
- **No environment overrides.** `SSL_CERT_FILE` and `SSL_CERT_DIR` are not honoured by family products.
- **The freshness check is optional** (rule 7). A consumer that skips it reads the last build, which the
  LaunchDaemon keeps current to within about a second of a trust change.
- **To remove a root, mark it Never Trust** in Keychain Access. The compiler infers nothing from a
  certificate's absence.

## Conformance

`README`, in this directory, says how to run the shared tables. The consumer table runs from a
product's own tests, against this installed copy at
`/usr/local/mavergreen/ca-certs/share/ca-certs/trust-cases/` or a checkout. The compiler table runs
against `libexec/ca-certs-compile` with `run-compiler-table.sh`. A product conforms when every consumer
row gives the verdict its `case` file states, and passes the DANE-EE and pinned-key check `README`
describes.

## The compiler's command line

Consumers don't need this, except for rule 7.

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
- `CA_CERTS_TREE`: a test hook. Production mode reads and writes this tree instead of
  `/usr/local/mavergreen/ca-certs`.
