# Trust policy

Every choice this product makes about whom your Mac trusts: the decision, what it beat, the evidence,
and what would change it. This file is the authority.

Measured on 2026-09-25, on a real Mac OS X 10.9.5 machine, against NSS 3.130.

## At a glance

**What gets trusted**

1. Mozilla's data is the source.
2. Only roots Mozilla trusts for websites are added.
3. A root past its "distrust after" date is left out.
4. Added roots are trusted for all uses, not only websites.

**What gets distrusted**

5. Only CAs Mozilla withdrew for misbehavior.
6. Distrust applies to secure websites (TLS) only.
7. Apple's own roots are never distrusted, and Apple's files are never edited.
14. Intermediates Mozilla blocks in OneCRL are distrusted for TLS too.

**How your Mac is changed**

8. A trust setting that already exists is never touched.
9. Every change is recorded and can be undone.
10. On macOS 11 and later, and on a disk you haven't booted from, only the bundle file is installed.
11. Updates are automatic, each release is tested on 10.9 and current macOS first, and every release
    says what changed.
12. Roots AquaTransport's root component also sets are left to it, whichever was installed first.
13. The bundle is the system output's bundle anchors, so it never holds a root this Mac denies for
    secure websites.
15. Trust is compiled for every family product.

---

## 1. Mozilla's data is the source

**Decision:** use `certdata.txt` from a pinned NSS release (Mozilla's security library), checked
against the SHA256SUMS file Mozilla publishes beside it.

**Instead of:**

| Alternative | Why not |
|---|---|
| curl.se's `cacert.pem`, or Python's certifi | They list only what to trust, so they can never say what to stop trusting. curl's has no versions, so updates can't be tracked. |
| Apple's current trust store | Its releases can't be pinned to. It's still used as evidence in #5. |

**Evidence:** our trusted set is fingerprint-identical to curl's bundle, which curl builds from
Mozilla's data, generated on the same day, apart from the roots in #3.

**Reconsider when:** Mozilla stops publishing `certdata.txt` with NSS releases.

## 2. Only roots Mozilla trusts for websites are added

**Decision:** add a root only if Mozilla marks it trusted for server authentication. That was 121
roots as of NSS 3.130.

**Not added:** roots Mozilla trusts only for email, and roots it retired from website use. Mozilla
retires a root by keeping the certificate and switching off its website trust.

## 3. A root past its "distrust after" date is left out

**Decision:** once a root's "distrust certificates issued after" date has passed, leave it out of
both the keychain and the bundle. As of NSS 3.130 that's one root: Izenpe.com, dated 2026-04-15.

**Instead of:** including it, as curl's bundle does. Neither the keychain nor a PEM file can express
"only before a date", so including it would also trust newer certificates that Mozilla rejects.

**What this doesn't do:** leaving a root out doesn't distrust it. When Apple ships it too, as 10.9
ships Izenpe.com, the keychain still trusts it, and so do Safari and Go. Only #5's denials take trust
away, and #5 says why there aren't more of them.

## 4. Added roots are trusted for all uses

**Decision:** `security add-trusted-cert -d -r trustRoot`, trusted for every purpose.

**Instead of:**

| Alternative | What it broke, measured with `www.google.com`'s chain |
|---|---|
| Websites only (`-p ssl`), Mozilla's exact scope | X.509 "basic" validation: success → `NOT_TRUSTED` |
| Websites + basic (`-p ssl -p basic`) | S/MIME validation: usage check → `NOT_TRUSTED` |
| **All uses (chosen)** | Nothing: every result matched the untouched machine |

**Why the narrower options break things:** many modern roots are cross-signed by a root Apple shipped
in 2013, and today 10.9 validates their chains through that old root, for every purpose. Once we add
the modern root itself, 10.9 anchors the chain on our copy. It finds no trust for the other purposes
and doesn't fall back to the old path.

**Cost:** a root Mozilla trusts only for websites is also trusted here for other purposes, such as
signed email. A certificate still has to be issued for that purpose to pass.

**Also:** AquaTransport and hand-added roots are already trusted this way.

**Reconsider when:** a root we add is shown to issue non-website certificates Mozilla wouldn't accept.

## 5. Only CAs Mozilla withdrew for misbehavior are distrusted

**Decision:** distrust only the roots of CAs Mozilla removed *for cause*, each listed with evidence in
[`withdrawn.md`](../withdrawn.md): 25 roots from Symantec (GeoTrust, thawte, VeriSign), StartCom,
Camerfirma, Certinomis and Entrust (including AffirmTrust), as of September 2026. Adding one is a
reviewed change.

**The scale:** 10.9 ships 211 roots, and 181 aren't trusted by Mozilla for websites. Apple's own
current store (`apple-oss-distributions/security_certificates`) still ships 38 of those and has
dropped the other 143.

**Instead of:** two stricter choices, below. Both stay possible. Each needs evidence we don't have
yet, and the steps to get it are listed.

### 5a. Stricter: also distrust roots retired for age

**What it would do:** also distrust roots Mozilla retired because they got old, not because their CA
misbehaved. Among them:

- the 17 that Mozilla still lists but no longer trusts for websites, such as GlobalSign Root CA,
  DigiCert Global Root CA, and the Go Daddy, COMODO and Entrust roots;
- the roots Mozilla removed outright for age, such as AddTrust, UTN-USERFirst, Baltimore and DST Root
  CA X3.

**Why not now:**

- **Age isn't evidence of harm.** Mozilla retires old roots as hygiene, on a schedule, while their
  CAs are in good standing.
- **A current Mac still trusts all 17.** Distrusting them would make a 10.9 machine stricter than
  Apple is today.
- **Big parts of the web chain through them.** In our test, distrusting GlobalSign Root CA broke
  `www.google.com` on 10.9. Adding GTS Root R1 (as #2 does) should give that chain another way to
  verify, but we tested the two changes separately, never together. Whether this choice breaks a site
  depends on which roots we've already added.
- **Unmeasured.** Nobody has counted what still depends on these roots.

**To make it with confidence:**

1. **Census.** For each candidate, count the unexpired certificates in the public Certificate
   Transparency logs that reach this root and *no root we trust*, cross-signs included.
   Pass: zero, or every one looked at and accepted.
2. **Site replay.** On a 10.9 machine with our added roots, load thousands of popular and
   long-tail sites, with and without this choice. Pass: every site that fails only under this choice
   also fails on a current Mac or in Firefox.
3. **Apple services.** Under this choice on 10.9, check Software Update, the App Store, iCloud
   sign-in and Mail. Pass: each works exactly as before.

About a day of work, most of it the census query.

### 5b. Strictest: distrust everything Mozilla doesn't trust, except Apple's own roots

**What it would do:** distrust 176 roots: the 181 that 10.9 trusts and Mozilla doesn't, less Apple's
own 5. That's 158 more than today. It includes everything in 5a, plus roots Mozilla never included
at all: government roots (the US Department of Defense and Federal PKI, Japan, Belgium…), national
ID schemes, and older commercial CAs.

**Why not now:**

- **Absence isn't distrust.** Mozilla's program decides what Firefox trusts by default. A root it
  never took in isn't a root it found unsafe.
- **Government and enterprise sites could break.** Sites that use their own PKI, like the US
  Department of Defense's, chain to roots Mozilla never included. Firefox users there install those
  roots themselves; on 10.9 we'd be actively blocking the ones Apple shipped.
- **Stricter than a current Mac.** Apple still ships 38 of these roots today.
- **Unmeasured,** like 5a, and with a longer tail of affected sites that are harder to find.

**To make it with confidence:** everything in 5a, plus:

1. **A government and institutional site list.** Add `.gov` and `.mil` sites and the national
   portals of countries whose roots are affected to the replay. Pass: as in 5a.
2. **A reason per root.** For each of the 38 a current Mac still trusts, find a reason beyond
   "Mozilla doesn't include it". Leave out any root that has none.
3. **A tested escape hatch.** Document how a user re-trusts one root for themselves (a user-level
   setting in Keychain Access overrides ours), and confirm on 10.9 that it works.

A few days of work, mostly finding sites and reviewing results.

### In between: distrust what both Apple and Mozilla have dropped

143 of the 181 are gone from both Mozilla's store and Apple's current one. Distrusting exactly those
can't make 10.9 stricter than a current Mac or Firefox, by construction. It's the natural first
widening once 5a's census exists, and needs the same three steps.

We found no published census of this kind. Mozilla's own discussions show nobody has taken on the
job: when Mozilla surveyed CAs about removing old roots, CAs asked Mozilla to publish usage data, and
Mozilla replied that measuring the impact was the CAs' job.

**Not repeated:** roots already on Apple's own 10.9 blocklist (DigiNotar, CNNIC, Trustwave and others,
in `SystemTrustSettings.plist`).

## 6. Distrust applies to secure websites (TLS) only

**Decision:** `security add-trusted-cert -d -r deny -p ssl`.

**Instead of:** distrusting for all uses. Mozilla's decisions are about website trust, so websites
only is the smallest change that does the job.

**Evidence, from a TLS-only distrust of one of Apple's built-in roots:**

- Keychain-verified `curl` rejected the site: `kSecTrustResultDeny`.
- X.509 "basic" validation of the same chain still passed.
- Mavergreen's Go toolchain honored the distrust.

**Why #4's problem doesn't apply:** the distrusted root is one of Apple's own certificates. A copy
of it goes into System.keychain alongside the setting and is recorded, so uninstall removes it,
but it's the same certificate, so chain building doesn't change.

## 7. Apple's own roots are never distrusted, and Apple's files are never edited

**Decision:** every change is a trust setting in the admin domain. That's the documented, reversible
mechanism Keychain Access itself uses. Apple's roots underpin software updates, the App Store and code
signing, so they're never distrusted.

**Instead of:**

| Alternative | Why not |
|---|---|
| Per-user trust settings | They help one user only, and writing them prompts for a password. |
| Replacing Apple's root store file | Hard to undo, and it breaks Apple's own verification. |

## 8. A trust setting that already exists is never touched

**Decision:** if a certificate already has an admin trust setting (yours, your IT department's,
AquaTransport's), leave it exactly as it is, record that, and never remove it on uninstall. If that
setting later goes away, the next update adds ours, and from then on it is ours.

**Instead of:** applying ours over it. Measured: re-adding a certificate *replaces* its settings. A
hand-added ISRG Root X1 went from 13 per-purpose settings to our 1.

**What this doesn't cover:** a trust setting this product made is ours. If you delete one of ours in
Keychain Access, the next update puts it back, because the record says it's ours and the release
still asks for it. To opt out of one root for yourself, give it a user-level setting in Keychain
Access, which takes precedence over admin settings, or uninstall.

**The one exception:** a deny AquaTransport's own installer wrote and AquaTransport later withdrew is
removed, as #12 explains.

## 9. Every change is recorded and can be undone

**Decision:** before its first change, save the admin trust settings. Then record every setting added
and every certificate imported. Uninstall reverses exactly that record.

**Evidence:**

- Restoring the saved settings brings the file back byte for byte.
- Restoring does *not* remove imported certificates from the keychain, which is why the record lists
  them too.

The one change uninstall never reverses is removing a deny AquaTransport withdrew (#12).

Uninstalling from a disk you haven't booted from is refused while that disk's record lists changes.
Its trust settings can only be undone by booting from it, and removing the record would strand them.

## 10. On macOS 11 and later, and on a disk you haven't booted from, only the bundle file is installed

**Decision:** install the PEM bundle and change no trust settings. From Big Sur on, macOS requires a
password to change admin trust.

**Instead of:**

| Alternative | Why not |
|---|---|
| Refuse to install | Developers on modern Macs would lose the bundle other products rely on. |
| Prompt for a password | `security` itself would ask for the password, which an installer script can't answer. |

**The same on a disk you haven't booted from, on any macOS:** `security` changes only the running
system's trust settings. So installing onto another disk installs the bundle as shipped and changes
no settings, and that disk's record says `keychain no` with the reason. Its trust settings are applied
at the first install or update made while running from it.

## 11. Updates are automatic, each release is tested on 10.9 and current macOS first, and every release says what changed

**Decision:** each new NSS release is picked up, rebuilt, and released if the build and its checks
pass. Each release's notes list the roots added, removed and distrusted since the previous release,
by name and fingerprint.

An update also takes back what the new release no longer asks for. A root it stops trusting loses
the setting we added, and the certificate we imported is deleted. A root it stops distrusting loses
our deny. Settings that aren't ours (#8, #12) stay.

**Tested before it ships:** a release is published only after its pkg passes on a 10.9 virtual
machine and on the newest macOS, on both Apple Silicon and Intel. Each run installs it, upgrades to it
from the previous release when there is one, reinstalls it and uninstalls it. On 10.9, every root's verdict is checked
against what the release asks for, and the trust settings must come back exactly as they were. On
current macOS, nothing but the bundle may change.

**Instead of:** keeping the generated certificate files in the repository. They'd be stale in every
automated update, and the release notes already show every change.

## 12. Roots AquaTransport's root component also sets are left to it, whichever was installed first

**Decision:** when AquaTransport's "Modern Root Certificates" component has been installed on the
disk since ca-certs last ran, any root on its list that has an admin trust setting is treated as its
setting, not ours. We drop it from our record, so no update and no uninstall ever undoes it. Our
receipt keeps a checksum of the component's receipt to tell. A setting ca-certs makes while the
component is already installed is one the component chose not to make, so it stays ours. Its list is
`aquatransport-roots.txt`, read from the AquaTransport download.

**Why:** that component never undoes its settings, even when AquaTransport is uninstalled. It
skips a root that's already in the System keychain, and denies its 8 roots for every use, replacing
any setting already there. So when it's installed *after* ca-certs, it leaves no trace for the roots
we'd already added. Without this rule, uninstalling ca-certs would take away the trust it meant to
add (Let's Encrypt, Amazon, Google and others) and its 8 denials. Installed *before* ca-certs, its
settings already exist, and #8 leaves them alone.

**Instead of:**

| Alternative | Why not |
|---|---|
| Say in the README which order to install in | Every AquaTransport update runs the root component again unless you uncheck it, so the order isn't really yours to keep. |
| Warn at uninstall only | You'd still lose the roots; the warning only says so. |
| Read AquaTransport's list from its source repository | The download is what's installed. The repository can differ from it. |

**What this costs:** a root on AquaTransport's list keeps its trust after you uninstall ca-certs,
even if you installed ca-certs first. That's what the root component would have done on its own.
The list comes from the current download, not the version you installed. A root a newer version
added is left alone even if your older one never set it.

**How it stays current:** the download's address never changes, so nothing there announces a new
version. Mavergreen/aquatransport-mirror keeps each download as its own release, and Renovate follows
it through `components/aquatransport/version`, which pins a version and its SHA-256. Every build
fetches the pinned download from the mirror, verifies it, and fails unless `aquatransport-roots.txt`
is exactly what `build/aquatransport-roots.sh` reads from it, component version included. A bump
whose roots and component are unchanged merges by itself and ships nothing. Any other bump stays red
until a person regenerates the file on the PR, reads the change and decides each difference; merging
it cuts a release. Handing roots over is simplest to reason about when its choices
are a subset of ours, so the build refuses to ship unless every root it trusts we trust, and every
certificate it distrusts is in `withdrawn.md` or `blocked.md`. A contradiction is never allowed.
Any other difference needs a line, with its reason, in `aquatransport-differences.txt`, and a line
there that no longer differs fails too. Today there are none. AquaTransport's 2026.11.03 component
stopped distrusting AAA Certificate Services and distrusts six eMudhra intermediates under it
instead, all six already in `blocked.md`.

**A deny AquaTransport withdrew is removed for it.** Its root component only ever adds settings, so a
certificate it stops distrusting stays distrusted on every Mac that ran the older version. That broke
Apple push notifications: the 2026.10.21 component denied AAA Certificate Services for every use, the
2026.11.03 component denies six intermediates under it instead, and installing the newer one left the
old deny in place. `aquatransport-withdrawn/` holds each certificate AquaTransport has withdrawn a deny
for. When its root component's receipt is present, ca-certs removes that certificate's admin setting
only if it is exactly what the installer wrote (one deny for every use, nothing else) and its date
falls in the 15 minutes before an install of the root component in `InstallHistory.plist`. The
installer writes the deny about a second before the install is recorded. A deny you made yourself has
no such install behind it and stays, as #8 says. The removal is recorded but never undone on
uninstall, unlike #9: putting the deny back would break push notifications again, and AquaTransport
itself no longer asks for it. ca-certs then stops `apsd`, which launchd starts again when it is next needed, so it reconnects.
The rule does nothing once the deny is gone.

**Reconsider when:** AquaTransport records its own claims somewhere we can read, or stops shipping
its root component; and drop `aquatransport-withdrawn/` once no supported Mac can still carry a
2026.10.21 deny, or when ca-certs replaces the system trust store.

## 13. The bundle is the system output's bundle anchors

**Decision:** on the running system, on every macOS, the bundle at the contract path is the system
output's `bundle-anchors.pem` (#15): the shipped bundle, less every certificate in `deny`. That
covers the admin domain's TLS denies, AquaTransport's, and ca-certs' own (`share/ca-certs/distrust/`
and `share/ca-certs/blocked/`). Every system compile, whether the installer's or the LaunchDaemon's,
replaces the bundle atomically and brings the receipt's `bundle-omitted` lines to match, so the
bundle and `system/` never disagree. A disk that wasn't booted keeps the bundle as shipped, until
its first boot compiles it.

**Why:** the keychain's verdict is the one Safari, Mail, the system `curl` and Mavergreen's Go
toolchains all reach. Programs that read only a PEM file can't see your denials, your IT
department's, or AquaTransport's. Without this, they would trust a root the rest of the Mac refuses.
The filtering used to be shell in `ca-certs-apply`, run at install time; it is now the compiler's,
so a deny reaches the bundle within about a second instead of at the next install.

**What counts as a deny:** the same rule Apple's evaluation and Go's use. Settings apply in order and
the first one that decides TLS wins. One restricted to another use (such as email), or to a single
hostname, doesn't count.

**Instead of:**

| Alternative | Why not |
|---|---|
| Ship one bundle and leave it alone | OpenSSL-based programs would keep trusting a root you denied. |
| Copy the keychain's whole verdict into the bundle | It would add the roots Apple ships that Mozilla doesn't trust (#5), which is what this product exists to avoid. |
| Filter in `ca-certs-apply`, at install time | A deny made after the last install reached the bundle only at the next one, and the filter was a fourth copy of the resolution rules. |

**What this doesn't cover:**

- **User-level settings.** Those are per user, and the bundle is shared. They reach a user's own
  output under `var/trust/uid/` (#15), never the shared bundle.

**Reconsider when:** a Mavergreen product needs the bundle to also leave out roots a user has denied.

## 14. Intermediates Mozilla blocks in OneCRL are distrusted for TLS too

**Decision:** each certificate `blocked.md` lists is distrusted for secure websites (TLS), the same
way as a withdrawn root (#6). `blocked.md` is Mozilla's OneCRL, its list of intermediates Firefox
refuses, every unexpired entry and nothing filtered by us, each row citing the Mozilla bug behind
its entry. `build/onecrl.sh` generates it, with `blocked/` and `blocked.entries`, and nobody edits
it by hand. `.github/workflows/onecrl.yml` runs the generator every day and proposes any change as
a pull request. The pull request merges itself when the release checks pass, and the nightly
release ships it.

**Why:** Mozilla publishes its trust decisions in two places. `certdata.txt` says which roots to
trust, and ca-certs follows it (#1). OneCRL blocks intermediates, and ca-certs didn't read it. When
eMudhra's intermediates turned out to have recoverable private keys (October 2026, bug
[2083382](https://bugzilla.mozilla.org/show_bug.cgi?id=2083382)), Mozilla blocked them in OneCRL.
Sectigo had cross-signed them from AAA Certificate Services, which 10.9 trusts and Apple no longer
updates. So without this, a 10.9 Mac with ca-certs still accepted them. Following OneCRL is Mozilla
making the decision, not ca-certs, and following it automatically keeps it that way.

**How the list is made:** OneCRL names a certificate by its issuer and serial number, or by its
subject and key, never by the certificate itself, and a trust setting needs the certificate. So the
generator matches OneCRL against CCADB's reports of intermediates, which carry each certificate. It
refuses, and changes nothing, when OneCRL has fewer than 800 records, when a download is empty or
doesn't parse, or when a run would remove more than 10% of `blocked/` at once, counting only
certificates that haven't expired. The record floor was rebaselined on 2026-12-01:
[Firefox's packaged dump](https://github.com/mozilla-firefox/firefox/blob/main/services/settings/dumps/security-state/onecrl.json)
held 920 records (timestamp 1795116559417), and the live records endpoint and full changeset
agreed on 935 records (timestamp 1796064790298), including all 920 packaged records, with no
pagination header. This was upstream shrink, not an incomplete download. OneCRL entries leave
only when their certificates expire, so a large removal of unexpired ones means bad input. A real one goes through a
manual run of `onecrl.yml` that allows it. Time alone cuts no release: when the only differences are
certificates expiring or gap entries turning a year old, the files stay as they are, and expired
entries are swept with the next real change.

**Cost, measured on 10.9 (2026-10-28, 774 certificates):**

- About 1 s to apply them all in one trust-settings import (0.94 s), and 0.79 s to remove them.
  One `add-trusted-cert` each took 3 min 53 s, and removing them 5 min 13 s.
- About 8 ms once per new process, to read the larger trust-settings file. Accepted: it's paid once,
  not per connection, and 50 `curl` requests showed no difference (−1%).

**Sites, measured on 10.9 (2026-10-28):** no site that loaded broke. Of the Tranco top 10,000,
only 4 sites serve a blocked certificate. Three already failed, two on a revoked certificate and
one on an expired one, and now fail on the deny instead. The fourth, fortinet.com, serves a blocked
"DigiCert Global CA G2", and still loads: 10.9 built a path around it, as Firefox does. The 27
sites of the CAs whose blocked certificates have unblocked twins, and the top 100, gave the same
results before and after.

**Instead of:**

| Alternative | Why not |
|---|---|
| Distrust AAA Certificate Services | Mozilla blocked the intermediates, not the root, and 10.9's own TLS code may still need AAA for Sectigo's older chains. |
| Wait for Apple | Apple doesn't update 10.9. |
| Keep the list by hand | A new OneCRL entry would reach 10.9 only when a person noticed it. |
| Only entries that chain to a root 10.9 or ca-certs trusts | Still 615 of 786 certificates, so no faster, and it's a judgment of ours on Mozilla's list. |
| One `add-trusted-cert` per certificate | Installs took 4 minutes and uninstalls 5. |

**What this doesn't cover:**

- **The bundle can't express it, and `deny` does.** A PEM bundle lists only roots, so programs that
  read only it (OpenSSL, `curl` built on it) can't see a blocked intermediate. They're safe from
  eMudhra's only because Mozilla also removed the roots those intermediates chain to. Family
  products read `deny` (#15), which names every blocked certificate on every OS.
- **OneCRL entries CCADB has no certificate for.** They can't be distrusted without the
  certificate. Most are long expired. `blocked.md` counts them and names any Mozilla added in the
  last year, and names any CCADB certificate it couldn't read, so the gap is visible.
- **A root ca-certs trusts.** OneCRL blocks a few self-signed certificates. Two are roots 10.9
  ships: Izenpe.com (2007, SHA-1 `30779E93…`) and Certum Trusted Network CA 2 (2011, SHA-1
  `3E5D358F…`). Neither is a root ca-certs trusts, so they're distrusted like the rest: Mozilla's
  decision. A blocked certificate that ca-certs trusts would be a contradiction, and
  `build/build-bundle.sh` refuses to build with one.

**Reconsider when:** OneCRL's or CCADB's format changes, or CCADB stops publishing the
certificates (PEMs), or a user reports a site that loads in Firefox but not on 10.9.

## 15. Trust is compiled for every family product

**Decision:** `ca-certs-compile` computes what this Mac trusts for secure websites (TLS) once, and
writes it as files under `/usr/local/mavergreen/ca-certs/var/trust`. Every Mavergreen product that
makes TLS connections reads those files and computes nothing of its own.
- `system/current/` is the system, admin and ca-certs result, for root, daemons and processes with
  no home directory. `uid/<uid>/current/` adds that user's own trust settings, and exists only while
  they have some. Every file is owned by root.
- A build holds `format` (`mavergreen-trust 2` or `mavergreen-trust 3`), `keychain-anchors.pem`, `bundle-anchors.pem`,
  `deny` and `inputs`. A consumer trusts the two anchor files together, subject to the applicable vetoes in `deny`.
  Each denied certificate is listed by its SHA-256 and SHA-1 and, when its bytes hold a tbsCertificate,
  by that element's SHA-256, so a re-encoded copy is refused too.
- For each certificate the compiler takes a result for secure websites, searching the domains in
  Apple's order: the user's (in that user's output), then admin, then the system domain's own
  records (`SystemTrustSettings.plist`, whose Denies Apple ships). The first domain whose result is
  anything but Invalid or Unspecified decides. A domain's result is its record for the certificate
  or, for a root with no record there, its default-root record (`security add-trusted-cert -D`).
  A root here is what Apple's isRootCert calls one: the issuer and subject names match once
  normalized, case and spacing aside in PrintableString values. In a record the first setting that
  applies to TLS sets the result; a later one replaces it only while that is Invalid or Unspecified.
  A domain whose record applies but ends Invalid (Result 0) also ends the search, as on 10.9, unless
  an earlier domain's record left the result Unspecified. When no domain decides, a root in Apple's
  root store is TrustRoot. So a user TrustRoot overrides an admin Deny, for that user's output, and
  an admin TrustRoot overrides a system Deny.
- For a TLS hostname in a PolicyString the compiler repeats the ordered search with the matching
  settings included. A winning Deny adds `host <name> ` before each digest, leaving the anchors
  available to other hosts. A scoped trust setting cannot create an anchor or override a global
  veto. The compiler writes format 3 only when scoped digests remain after global vetoes. The
  supported scope is an exact ASCII name (including ASCII IDNA labels), folded to lowercase
  without a final dot. Wildcards, non-ASCII strings, IPv6 literals and other PolicyStrings outside
  the grammar in [CONSUMER.md](../trust-cases/CONSUMER.md) do not participate in hostname matching.
- A global Deny puts the certificate in `deny`, and a globally denied certificate is never an anchor,
  from any source: a Deny beats the root store's TrustRoot, and anything in the bundle. ca-certs' own
  `distrust/` and `blocked/` certificates are in `deny` on every OS, and a file there that is not a
  certificate stops the compile.
- Every Deny gives a `sha1` line, because trust
  settings are keyed by SHA-1, and a `sha256` line too when some entry carries the certificate's
  bytes. `distrust/` and `blocked/` certificates give all available hashes. A consumer denies a chain certificate
  that matches any applicable line, so a SHA-1 over-match can only over-deny.
- A trust setting that ends the search with anything but Deny anchors the certificate where it
  sits, self-signed or not, as 10.9 trusts it: TrustRoot, TrustAsRoot, Invalid, and a Result
  outside 0..4. 10.9 never asks whether a certificate its trust settings trust is self-signed.
  Unspecified, at the end, anchors nothing. A certificate whose bytes don't parse, or aren't known,
  anchors nothing, though a Deny still denies it by hash. The root store's TrustRoot, which stands
  in for the records `SystemTrustSettings.plist` gives Apple's roots, anchors a certificate only when
  its issuer bytes equal its subject bytes. A malformed trust-settings record voids its whole
  domain, as 10.9 does, with one stderr line. A record is found by its uppercase SHA-1 key, as
  Apple looks it up.
- `deny` takes the winning Deny of every certificate, whoever set it, and ca-certs' own withdrawn
  roots and blocked intermediates on every OS. Apple's own roots are never added to it by ca-certs
  (#7).
- A LaunchDaemon recompiles within about a second of a trust change, and the installer compiles
  once after it applies. The release ships a build of the bundle and ca-certs' own denies as the
  bootstrap, valid from the moment the payload lands.
- To remove a root, mark it Never Trust in Keychain Access. The compiler infers nothing from a
  certificate's absence.

The rules consumers follow are in `share/ca-certs/trust-cases/CONSUMER.md`, with the tables that pin
them.

**Why:** every product that makes TLS connections (Go's toolchains, OpenSSL, Zig, later Rust and the
JVM) used to work out "what does this Mac trust?" for itself, and the answers drifted: a deny
honoured by one product was ignored by another. `ca-certs-apply` held a fourth copy. Compiling once,
to files, gives one answer, which a consumer reads without Security.framework, and which stays
current without each product running a launchd job of its own.

**Instead of:**

| | Alternative | Why not |
|---|---|---|
| A | Each product reads the keychain itself, to shared rules and shared tests | Four or more implementations, and the drift continues. |
| B | A shared C library that consumers link | Go's and Zig's standard libraries can't easily link C. A cross-built program would then need it at run time, with a fallback that is a second implementation, and each language needs a binding. |
| C | **A trust compiler in ca-certs, writing resolved files** | **Adopted.** It costs a LaunchDaemon, and makes ca-certs a required dependency of every family product that makes TLS connections. |

**What this doesn't cover:**

- **Policy beyond "TLS server trust or not".** A setting restricted to a hostname is skipped. The
  Application, KeyUsage and AllowedError keys are ignored, so an app-restricted SSL trust counts for
  every program, as it does in Go 1.17 and OpenSSL.
- **Per-user outputs on macOS 11 and later.** Whether those Macs keep user trust in the same
  per-user plist hasn't been confirmed on a real Mac, so they get the system output until it is.
- **Other bundles** (Homebrew, MacPorts, pkgsrc, certifi) and `SSL_CERT_FILE` and `SSL_CERT_DIR`.
  They aren't inputs, and family products don't honour the variables.
- **Users' login keychains.** The daemon doesn't watch them, and they aren't listed in `inputs`. A
  user-trust change rewrites that user's plist, which it does watch. The compiler reads them, as
  root, only for certificate bytes, only when each is a regular file the user owns, and under a
  two-minute watchdog.

The standalone archive's system store stands in for the host's system domain with a pinned capture of
Mavericks 10.9's own roots and trust settings (`ingredients/mavericks-109-roots/`), so every build host
compiles the same store.

**Reconsider when:** a product needs trust constraints beyond TLS server use, or the per-user
plist is confirmed to work on current macOS.
