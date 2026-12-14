#ifndef COMPILE_USERPLIST_H
#define COMPILE_USERPLIST_H
#include <stdint.h>

/* The user domain's files (the spec's "User domain"): in /Library/Security/Trust Settings/, a
 * file named <UUID>.plist, the UUID in canonical 8-4-4-4-12 hex form, is the trust settings of
 * the user whose GeneratedUID it is. Portable: the GeneratedUID-to-uid mapping is passed in. */

/* 1 with the UUID's 16 bytes in uuid when name is exactly "<8-4-4-4-12 hex>.plist" (hex digits
 * of either case, as uuid_parse takes them), else 0 (Admin.plist, anything else). */
int user_plist_name(const char *name, uint8_t uuid[16]);

/* The directory service, both ways. to_uid maps a GeneratedUID to a uid: 0 with *uid set, 1
 * when it names no local user, -1 (errno set) when the lookup itself failed. to_uuid maps a uid
 * to its own GeneratedUID: 0 with uuid set, 1 when there is none, -1 (errno set) on failure. */
typedef struct {
  int (*to_uid)(const uint8_t uuid[16], long *uid);
  int (*to_uuid)(long uid, uint8_t uuid[16]);
} uuid_mapper;

typedef struct { long uid; char *path; } user_plist;

/* Every user file in dir that is its user's own, as (uid, dir/name), sorted by uid, into a fresh
 * *out (*n long; free with user_plists_free). A file is a user's when its UUID maps to a uid
 * whose own GeneratedUID is that UUID, byte for byte: Apple reads only that file, so a UUID that
 * maps to no user, or an alias that maps to one (a compatibility UUID), is ignored. Two files
 * that still map to one uid (names differing only in case) keep the first by name (strcmp). A
 * missing dir gives none. 0, or -1 (errno set) when dir can't be listed for another reason, a
 * readdir fails mid-listing, a lookup fails (not "no such user") or memory ran out: a partial
 * answer would make a live user's output look orphaned. */
int user_plists_list(const char *dir, const uuid_mapper *map, user_plist **out, int *n);
void user_plists_free(user_plist *l, int n);

/* A user file that can't be opened or read, with errno err: 0 when the
 * user is skipped silently (nothing written, nothing removed): ENOENT, the user has no file (it
 * went since the listing), or EACCES not as root, another user's file is not ours to read. 1 for
 * any other failure, EACCES as root included: the run fails (one stderr line, exit 1, nothing
 * more published, the user's previous build kept), failing closed. */
int user_unreadable_fails(int is_root, int err);

/* A user's keychain file, by its status lst (fstat of a descriptor opened O_NOFOLLOW), is read (as
 * root) only when it is a regular file (not a symlink, FIFO, device or directory) that uid owns: 1,
 * else 0. */
struct stat;
int user_keychain_ok(const struct stat *lst, long uid);
/* Changes the current directory to home/Library/Keychains, each step opened without following a
 * symlink and checked by its descriptor: 1 when Library and Keychains are directories (not
 * symlinks) that uid owns, else 0, and then the user's keychains are not read. The caller restores
 * the current directory either way. Standing in the checked directory, a swap after the check
 * sends root nowhere else. */
int user_keychain_dir_enter(const char *home, long uid);

/* The largest user keychain root copies and reads: 64 MiB (a login keychain is a few MB). One
 * larger is skipped, so a user can't make root write without bound. */
#define KEYCHAIN_MAX (64L * 1024L * 1024L)
#include <sys/types.h>
int keychain_too_big(off_t size);

/* One user's keychain budget: at most KEYCHAIN_NAMES_MAX *.keychain names considered (in the
 * directory's order, before any sort or open), KEYCHAIN_FILES_MAX files (a user has a handful; 32
 * leaves room), KEYCHAIN_MAX bytes copied and KEYCHAIN_CERTS_MAX certificates taken in all (a
 * login keychain holds tens). Each file is taken once by its device and inode, so hard links can't
 * make root read one file again. */
#define KEYCHAIN_NAMES_MAX 256
#define KEYCHAIN_FILES_MAX 32
#define KEYCHAIN_CERTS_MAX 1024
typedef struct {
  int n, certs, said_too_big;
  off_t bytes;
  struct { dev_t dev; ino_t ino; } seen[KEYCHAIN_FILES_MAX];
} keychain_budget;
enum { KB_TAKE, KB_SEEN, KB_SPENT, KB_TOOBIG };
void keychain_budget_init(keychain_budget *b);
/* KB_TAKE (counted), KB_SEEN (a file already taken: skip it), KB_TOOBIG (a new file over
 * KEYCHAIN_MAX: counted as a file, never read), or KB_SPENT (it would pass the budget: skip it and
 * the rest). */
int keychain_budget_take(keychain_budget *b, const struct stat *st);
/* One more certificate: 1 when it is within KEYCHAIN_CERTS_MAX (and counted), else 0. */
int keychain_budget_cert(keychain_budget *b);

/* Copies at most size bytes (the fstat size when the file was checked) from fd into a new file
 * (0600, created exclusively) in dir, root's own directory; its path into out. 0, or -1 with
 * nothing left behind. */
int keychain_copy(int fd, off_t size, const char *dir, char *out, size_t outn);

/* Removes OUTROOT/uid/<n> for every n (only n == only, unless only is -1) with no file in dir.
 * Each removal is decided again under the writer's lock (remove_uid_if) by a fresh listing, so a
 * file that has appeared since, and a uid/<n> just written for it, are kept. When the listing
 * fails (user_plists_list's -1), nothing is removed. Unless only is set, a stray in OUTROOT/uid
 * (uid_dir_name 0: uid/0501, a crash's <name>.tmp) goes too. With no uid/<n> to consider, dir is
 * not listed. 0; 1 when a removal failed; -1 (errno set) when the listing failed or memory ran
 * out, no uid/<n> removed. */
int user_outputs_prune(const char *outroot, const char *dir, const uuid_mapper *map, long only);
#endif
