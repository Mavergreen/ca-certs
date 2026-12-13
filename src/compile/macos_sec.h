#ifndef COMPILE_MACOS_SEC_H
#define COMPILE_MACOS_SEC_H
#include "entries.h"

/* Darwin only. Appends one entry per certificate with trust settings in domain d (D_SYSTEM,
 * D_ADMIN or D_USER, as Security.framework sees them for the calling user), each holding a copy
 * of its DER. Admin and user settings become tsdicts (an empty or absent array sets
 * empty_array); system entries carry none, as resolution treats them as TrustRoot.
 * errSecNoTrustSettings adds nothing; any other enumeration error sets out->domain_fails[d]. A
 * certificate whose settings fail to read gets no dicts and empty_array 0, so Unspecified.
 * CA_CERTS_COMPILE_DEBUG=1 reports those failures on stderr. 0 on success, -1 on allocation
 * failure (out stays freeable with entries_free). */
int sec_read_domain(enum domain d, entries *out);
#endif
