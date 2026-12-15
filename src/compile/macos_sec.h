#ifndef COMPILE_MACOS_SEC_H
#define COMPILE_MACOS_SEC_H
#include <stddef.h>
#include <stdint.h>
#include "span.h"
#include "entries.h"

/* Darwin only. */

/* Appends one D_SYSTEM entry, holding a copy of its DER and no settings (resolution treats a
 * root-store certificate as TrustRoot when no domain decides), per certificate of SecTrustSettingsCopyCertificates(system).
 * errSecNoTrustSettings adds nothing; any other error sets out->domain_fails[D_SYSTEM]. 0, or -1
 * on allocation failure (out stays freeable with entries_free). */
int sec_read_system(entries *out);

/* The admin domain's trust settings (SEC_ADMIN), the system domain's own records (SEC_SYSTEM:
 * SystemTrustSettings.plist, which SecTrustSettings.cpp's CreateTrustSettings reads directly), or
 * the invoking user's (SEC_USER), from SecTrustSettingsCreateExternalRepresentation, which needs
 * no root: 1 with the bytes in a fresh *xml (*n long; free it), 0 when there are none
 * (errSecNoTrustSettings), -1 when the call fails (err says how), -2 on allocation failure. */
enum sec_domain { SEC_ADMIN, SEC_SYSTEM, SEC_USER };
int sec_export(enum sec_domain d, uint8_t **xml, size_t *n, char *err, size_t errlen);

/* The admin domain's candidate certificates from Security.framework, in order, to cb (which
 * copies what it keeps; nonzero stops): the certificates of SecTrustSettingsCopyCertificates(admin),
 * then every certificate in /Library/Keychains/System.keychain. A source that can't be read is
 * skipped (only CA_CERTS_COMPILE_DEBUG=1 says so): a missing candidate can only turn a Deny into
 * sha1-only, which fails closed. 0, or -1 when cb failed. */
int sec_admin_candidates(int (*cb)(span der, void *ctx), void *ctx);
/* The user-and-admin-only read --standalone makes: the certificates of
 * SecTrustSettingsCopyCertificates(admin), never the System keychain's, failing closed. 0 (none
 * when the domain has no settings), -1 when cb failed, 1 when the certificates can't be read (any
 * status but errSecNoTrustSettings, or a certificate without data): err says how. */
int sec_admin_certs(int (*cb)(span der, void *ctx), void *ctx, char *err, size_t errlen);

/* Every certificate in the keychain file at path, opened with SecKeychainOpen and searched alone
 * with SecItemCopyMatching, to cb as above. A keychain that can't be opened or searched gives
 * none (only CA_CERTS_COMPILE_DEBUG=1 says so). 0, or -1 when cb failed. */
int sec_keychain_certs(const char *path, int (*cb)(span der, void *ctx), void *ctx);
#endif
