# CA Certificates for Mavericks

Mozilla's Certificate Authority certs for Mac OS X 10.9 Mavericks.

You'll want [AquaTransport](https://mavericksforever.com/#setup),
which implements the latest Transport Layer Security protocols and installs some recent root certs.

For automated updates to a more complete set of trusted roots, install this package.

ca-certs compiles this Mac's trust into files that every Mavergreen product making TLS connections
reads, so a root you distrust in Keychain Access is distrusted by all of them. To remove a root,
mark it Never Trust in Keychain Access: nothing is inferred from a root being absent. See
[docs/TRUST-POLICY.md](docs/TRUST-POLICY.md) #15.

The compiler's command line and test hooks are in [docs/ca-certs-compile.md](docs/ca-certs-compile.md).
