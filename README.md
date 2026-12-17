# CA Certificates for Mavericks

Mozilla's Certificate Authority certs for Mac OS X 10.9 Mavericks.

You'll want [AquaTransport](https://mavericksforever.com/#setup),
which implements the latest Transport Layer Security protocols and installs some recent root certs.

For automated updates to a more complete set of trusted roots, install this package.

ca-certs compiles this Mac's trust into files that every Mavergreen product making TLS connections
reads. To remove a root, mark it Never Trust in Keychain Access: nothing is inferred from a root being
absent. A Never Trust for all users (the admin domain) reaches every product. One for only your own
user reaches your own programs, and only on 10.x: on macOS 11 and later, no per-user output is
written yet, so it reaches nothing. See [docs/TRUST-POLICY.md](docs/TRUST-POLICY.md) #15.

A Keychain TLS denial for one DNS hostname applies to that hostname only. For example, denying
an issuer for `localhost` leaves sites using the same issuer eligible under other names. Stores
with hostname rules require a format-3 reader. Update those readers before installing this release
and restart programs that load trust once. Stores with only global rules still use format 2.

The compiler's command line and test hooks are in [docs/ca-certs-compile.md](docs/ca-certs-compile.md).

## Standalone archive

Each release also publishes `ca-certs-<version>-macos-universal.tar.gz`, for people who want the trust
files without running an installer. Unpack it anywhere you own. Its trust store is already compiled,
and `var/trust/system/current` holds it.

What the archive trusts: Mavericks' own roots, the Mozilla bundle, and ca-certs' Never Trust lists,
which cover AquaTransport's.

Roots you add and Never Trust marks you set in your own keychains, and your admin trust settings, are
not in it. They apply after you run `libexec/ca-certs-compile --standalone` from the unpacked tree. It
reads your keychains and your user and admin trust settings (AquaTransport's are admin settings, so
they apply), never the system keychain, and writes only `var/trust/uid/<your uid>/` in that tree. If a
trust setting can't be read, it stops with an error and leaves what was there. Rerun it after each
keychain change.

The archive holds the compiled store and the tools, not `trust-cases/`: that ships in the package
only. Products that need the trust tests run them against `trust-cases/CONSUMER.md`'s installed copy at
`/usr/local/mavergreen/ca-certs/share/ca-certs/trust-cases/` or a checkout.

The package is the form that stays current: it recompiles this Mac's trust when it is installed and when trust
settings change. The archive does not.
