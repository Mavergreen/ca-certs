#ifndef COMPILE_MACOS_USER_H
#define COMPILE_MACOS_USER_H
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include "span.h"
#include "userplist.h"

/* Darwin only. The user domain in production (the spec's "User domain"). */

/* A user file's GeneratedUID to its uid: mbr_uuid_to_id, proceeding only when the id is an
 * ID_TYPE_UID. 0 with *uid set; 1 when there is no such user (ENOENT), or it is a group or a uid
 * above 2^31-1, which --uid can't name; -1 with errno set when the lookup itself failed. */
int user_uuid_to_uid(const uint8_t uuid[16], long *uid);
/* A uid to its own GeneratedUID: mbr_uid_to_uuid. 0 with uuid set, 1 when there is none, -1
 * with errno set when the lookup failed. */
int user_uid_to_uuid(long uid, uint8_t uuid[16]);
/* The two, for user_plists_list, which requires the round trip. */
extern const uuid_mapper user_mapper;

/* 1 when this Mac gets per-user outputs: Darwin before 20 (macOS 10.x). 0 from macOS 11 on, per
 * the spec's "Spike first: user trust on current macOS", outcome (b). */
int user_outputs_supported(void);

/* A user's trust-settings file at path, which may be XML or binary, as XML: read, then
 * CFPropertyListCreateWithData and CFPropertyListCreateData(kCFPropertyListXMLFormat_v1_0).
 *   1: the XML in a fresh *xml (*n long; free it), *st the file's status;
 *   0: the file can't be opened or read: *errnum is the errno (for user_unreadable_fails), err
 *      says why, *xml NULL, *st unset;
 *  -1: CF can't read it, so the domain is void, as Apple's initFromData has it: err says why,
 *      *st set, *xml NULL;
 *  -2: out of memory. */
int user_plist_xml(const char *path, uint8_t **xml, size_t *n, struct stat *st, int *errnum,
                   char *err, size_t errlen);

/* The user's keychain files, each ~/Library/Keychains/<name>.keychain (the home from getpwuid, or
 * the test hook CA_CERTS_USER_HOME), in name order: when ~/Library and ~/Library/Keychains are real
 * directories uid owns (user_keychain_dir_enter), each keychain opened without following a symlink
 * that fstat shows to be a regular file owned by uid (user_keychain_ok), no larger than
 * KEYCHAIN_MAX and within the user's budget (keychain_budget_take: a file already read is skipped;
 * past the budget, one stderr line and the rest are skipped), is copied (up to its fstat size) into OUTROOT/.tmp-keychains (keychain_tmp_open,
 * under the writer's lock), and the copy's certificates go through sec_keychain_certs to cb (which
 * copies what it keeps; nonzero stops). A home, a directory or a keychain that can't be read, or
 * fails those checks, is skipped (only CA_CERTS_COMPILE_DEBUG=1 says so); one too large, or a
 * temporary directory or current directory that can't be had, is skipped with one stderr line.
 * They are not inputs: the daemon doesn't watch them (docs/TRUST-POLICY.md #15). 0; -1 when cb
 * failed or memory ran out; 1 when the run can't go back to its current directory (one stderr
 * line). */
int user_keychain_candidates(long uid, const char *outroot, int (*cb)(span der, void *ctx), void *ctx);
#endif
