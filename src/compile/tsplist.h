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
 * Appends one entry of domain dom per trustList key, with sha1 (and have_sha1) from the key and
 * one tsdict per trustSettings element, by the rules of the Security.framework reader:
 *   - kSecTrustSettingsPolicy present: policy_present; policy_ssl when it is data holding the
 *     contents of OID 1.2.840.113635.100.1.3 (kSecPolicyAppleSSL);
 *   - kSecTrustSettingsPolicyString present: has_policystring;
 *   - kSecTrustSettingsResult present: result_present; result_numeric when it is an integer that
 *     fits an int, or a real holding a whole number that fits an int, as CFNumberGetValue to an
 *     int succeeds exactly then (anything else is Invalid);
 *   - Application, KeyUsage, AllowedError and any other key: ignored;
 *   - an empty or missing trustSettings: empty_array;
 *   - an element that is not a dict: Invalid (result_present, not result_numeric), never TrustRoot.
 * The entry's DER is the first of candidates[0..ncand) whose SHA-1 equals the key and whose
 * issuer TLV and serial contents equal issuerName and serialNumber byte for byte; with none,
 * der.n is 0 (resolve's missing:<sha1> form).
 *
 * 0, or -1 on a parse or shape error with err set and out as it was before the call. */
int tsplist_entries(span xml, enum domain dom, span *candidates, int ncand, entries *out,
                    char *err, size_t errlen);
#endif
