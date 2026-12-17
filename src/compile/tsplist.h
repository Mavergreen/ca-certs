#ifndef COMPILE_TSPLIST_H
#define COMPILE_TSPLIST_H
#include <stddef.h>
#include "span.h"
#include "entries.h"

/* The trust-settings plist path (the spec's "Amendment (2026-12-13)" and "User domain"). xml is
 * an XML trust-settings plist, as SecTrustSettingsCreateExternalRepresentation or a user's
 * /Library/Security/Trust Settings/<GeneratedUID>.plist holds it: a root dict whose trustList
 * dict is keyed by the certificate's SHA-1 (40 hex digits) and whose values hold issuerName,
 * serialNumber, modDate and trustSettings.
 *
 * The whole document is first validated as Apple does when it loads a domain (the spec's
 * "Amendment (2026-12-13, shipyard ruling A)"): the root a dict; trustVersion a number read as
 * SInt32 without loss, neither 0 nor more than 1; trustList a dict; each record a dict with
 * issuerName and serialNumber data, modDate a date, trustSettings absent or an array; each
 * element a dict with Policy and Application data, PolicyString a string, and AllowedError,
 * Result and KeyUsage lossless SInt32 numbers, each when present. A document that fails to
 * parse, or any failing check, voids the whole domain: nothing is appended.
 *
 * Otherwise appends one entry of domain dom per trustList key that is 40 uppercase hex digits
 * (Apple's exact lookup: any other key, lowercase included, never matches a certificate and adds
 * nothing), with sha1 (and have_sha1) from the key, and one for the key
 * kSecTrustRecordDefaultRootCert, the domain's default-root record (default_root set, no sha1, no
 * DER); each with one tsdict per trustSettings element:
 *   - kSecTrustSettingsPolicy present: policy_present; policy_ssl when it holds the contents of
 *     OID 1.2.840.113635.100.1.3 (kSecPolicyAppleSSL);
 *   - kSecTrustSettingsPolicyString present: has_policystring and the canonical host when supported;
 *   - kSecTrustSettingsResult present: result_present and result_numeric, with its value;
 *   - Application, KeyUsage, AllowedError and any other key: ignored;
 *   - an empty or missing trustSettings: empty_array.
 * The entry's DER is the first of candidates[0..ncand) whose SHA-1 equals the key and whose
 * issuer TLV and serial contents equal issuerName and serialNumber byte for byte (lengths
 * included); with none, der.n is 0 (resolve's missing:<sha1> form).
 *
 * 0; 1 when the domain is void, with the first failing check (or the parse error) in err; -1 when
 * memory ran out, err set. On 1 and -1, out is as it was before the call. */
int tsplist_entries(span xml, enum domain dom, span *candidates, int ncand, entries *out,
                    char *err, size_t errlen);
#endif
