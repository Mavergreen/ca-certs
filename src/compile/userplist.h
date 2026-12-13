#ifndef COMPILE_USERPLIST_H
#define COMPILE_USERPLIST_H
#include <stdint.h>

/* The user domain's files (the spec's "User domain"): in /Library/Security/Trust Settings/, a
 * file named <UUID>.plist, the UUID in canonical 8-4-4-4-12 hex form, is the trust settings of
 * the user whose GeneratedUID it is. Portable: the GeneratedUID-to-uid mapping is passed in. */

/* 1 with the UUID's 16 bytes in uuid when name is exactly "<8-4-4-4-12 hex>.plist" (hex digits
 * of either case, as uuid_parse takes them), else 0 (Admin.plist, anything else). */
int user_plist_name(const char *name, uint8_t uuid[16]);

/* Maps a GeneratedUID to a uid: 0 with *uid set, or nonzero when it names no local user. */
typedef int (*uuid_to_uid_fn)(const uint8_t uuid[16], long *uid);

typedef struct { long uid; char *path; } user_plist;

/* Every user file in dir whose UUID map maps, as (uid, dir/name), sorted by uid, into a fresh
 * *out (*n long; free with user_plists_free). A file whose UUID maps to no user is ignored. Two
 * files mapping to one uid keep the first by name (strcmp). A missing dir gives none. 0, or -1
 * (errno set) when dir can't be listed for another reason or memory ran out. */
int user_plists_list(const char *dir, uuid_to_uid_fn map, user_plist **out, int *n);
void user_plists_free(user_plist *l, int n);
#endif
