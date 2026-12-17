# The consumer contract

This is what every Mavergreen product that makes TLS connections does with the trust ca-certs
compiles. It ships as `share/ca-certs/trust-cases/CONSUMER.md`, with the consumer table that pins it.

1. **Which directory.** `var/trust/uid/<getuid()>/current/` if it exists, else `var/trust/system/current/`. Root,
   daemons and processes with no home directory get the system output. Resolve `current` once and read every
   file from that build, so a build published mid-read can't mix with the last. A consumer may re-resolve
   `current` between verifications and reload when its target changes, each load reading every file from one
   build; this is recommended, not required. A consumer that loads once per process keeps that build, a broken
   one included, until it restarts.
2. **Read `format` first.** Accept only `mavergreen-trust 1`, `mavergreen-trust 2` or `mavergreen-trust 3`.
   `deny` lines are `sha256 <64 lowercase hex>` or `sha1 <40 lowercase hex>`; formats 2 and 3 may also hold
   `tbs-sha256 <64 lowercase hex>`, the SHA-256 of the tbsCertificate element exactly as it appears in the
   certificate's bytes (not re-encoded). A `tbs-sha256` line in a format-1 store is malformed.
   Format 3 also allows `host <name> <algorithm> <digest>` with the same three digest forms and single
   ASCII spaces. The name is 1–253 ASCII bytes from `[a-z0-9._-]` with no terminal dot. Reject malformed
   rows, including host rows in older formats. The compiler writes format 2 when all vetoes are global.
3. **Read `deny` before the anchors.** Missing, unreadable or malformed means: trust nothing, write one stderr line
   naming the path, and fail verification. The same goes for an anchor file that is missing or unreadable, or
   that holds a certificate block that does not parse (text between blocks is fine). A broken store fails every
   verification, including one where the caller names its own anchors.
4. **Anchors:** `keychain-anchors.pem` ∪ `bundle-anchors.pem`. A non-self-signed anchor is trusted where it sits
   (OpenSSL: trusted-at-depth, without `-partial_chain`).
5. **Veto:** reject any verification where a certificate in the chain the consumer builds, or the anchor it
   reaches, has its SHA-256, SHA-1 or tbs-SHA-256 in `deny`, even when the chain does not verify: denied beats untrusted. This
   includes the leaf, intermediates, the anchor, DANE-EE matches and pinned keys. A certificate the server sends
   that is not in that chain is ignored: it passes no trust, and 10.9's own trust evaluation ignores it too.
   Stacks may build different chains from the same certificates; the table's rows use only chains every stack
   builds the same way.
   - **Host scope.** Apply global vetoes on every connection. A scoped digest match vetoes only its exact
     reference host. Fold ASCII letters to lowercase and remove one terminal dot before comparing. Use
     the requested verification names and client SNI, never a certificate SAN or a reverse DNS lookup.
     Any matching requested name suffices. If no identity is available, a scoped digest hit vetoes
     verification. A different known name with the same issuer remains eligible. These rules apply
     with explicit CA files and custom roots too. A scoped rule grants no trust.
   - **Host changes on resumption.** Evaluate the current connection's requested identity. A previous
     name or a previous clean verdict does not establish that the resumed peer is allowed.
   - **Several chains.** A verifier that builds more than one chain drops the denied ones, and accepts if a
     clean one remains. It refuses as denied only when no clean chain remains and some chain, or its deny
     probe, reached a denied certificate.
   - **A pin is a verification.** Where an application checks a pinned key or a DANE-EE match itself (Go:
     `VerifyPeerCertificate` or `VerifyConnection`, even under `InsecureSkipVerify`), the product first
     refuses a leaf in `deny`, and fails on a broken store. A connection with verification turned off and no
     such check (Go: `InsecureSkipVerify` with neither callback; OpenSSL: `SSL_VERIFY_NONE`) verifies
     nothing, and is left as upstream. This holds in both directions: a server that requests client
     certificates without verifying them, and pins instead, gets the same leaf veto and broken-store failure.
   - **Resuming a TLS session is a verification.** A consumer that resumes, client or server, re-checks the
     session's peer chain against the deny list it holds now, and refuses on a broken store, before accepting
     the resumption; otherwise it falls back to a full handshake. A consumer that cannot re-check refuses to
     resume. A session verified under an earlier build never carries that verdict past a reload.
   - **Unparseable certificates.** A presented certificate the stack cannot parse is refused under every
     stack. On the connection path, the product checks its raw bytes against `deny` (SHA-256, SHA-1, and the
     tbsCertificate lifted leniently), so that the refusal reads "denied" when one of them matches. Library
     callers that parse the bytes themselves get the stack's parse error.
   - **Denied is the last word.** Under any verify callback, including one that lets every error pass, the
     error a denied chain reports is the deny.
6. **Without ca-certs** (no `var/trust/`): the product's upstream behaviour, with one stderr line saying that
   ca-certs is missing.
7. **Optional freshness check.** A consumer may compare `inputs` with the file status of the inputs and
   report that the build is stale. It never runs the compiler: that needs root, and the LaunchDaemon does it.
   A relative path in `inputs` is relative to the tree, the directory that holds `var/`.

The contract is versioned by `format`. It is bumped when the output files' syntax or meaning
changes, or when a consumer rule changes so that a conforming consumer would accept a build it
used to refuse. A change to what the compiler decides does not bump it, and neither does a rule
that refuses more of the builds no producer writes.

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
  LaunchDaemon keeps current to within about a second of a trust change. `inputs` lists only files the
  daemon watches, so a user's keychains are not in it.
- **To remove a root, mark it Never Trust** in Keychain Access. The compiler infers nothing from a
  certificate's absence.

## Conformance

`README`, in this directory, says how to run the shared tables. The consumer table runs from a
product's own tests, against this installed copy at
`/usr/local/mavergreen/ca-certs/share/ca-certs/trust-cases/` or a checkout. The compiler table runs
against `libexec/ca-certs-compile` with `run-compiler-table.sh`. A product conforms when every consumer
row gives the verdict its `case` file states, and passes the DANE-EE and pinned-key check `README`
describes.

The compiler's command line, test-only flags and environment hooks are for people working on the compiler:
https://github.com/Mavergreen/ca-certs/blob/main/docs/ca-certs-compile.md
