#ifndef COMPILE_STANDALONE_H
#define COMPILE_STANDALONE_H
#include <stddef.h>
#include <sys/stat.h>

/* --standalone's tree: the unpacked archive the program was run from. Portable. */

/* The tree's Mavericks fixture, relative to the tree: the system domain --standalone compiles over. */
#define STANDALONE_FIXTURE "share/ca-certs/mavericks-109-roots"

/* openssl35's rule for a tree (its patch 0004), from one path's lstat: SR_OK when st is a real
 * directory (with regular set, a regular file), owned by root or by uid, and neither group- nor
 * other-writable; otherwise the first rule it breaks. */
enum { SR_OK, SR_SYMLINK, SR_TYPE, SR_OWNER, SR_WRITABLE };
int standalone_path_rule(const struct stat *st, int regular, long uid);

/* EXE, the program's own path with every symlink resolved: its directory into *exedir and that
 * directory's parent, the tree, into *tree (fresh strings; free them). 0, or -1 when EXE has no
 * such parent (a program in / or in a top-level directory) or memory ran out. */
int standalone_tree_of(const char *exe, char **tree, char **exedir);

/* Every path --standalone reads or writes below TREE, and EXEDIR, held to standalone_path_rule
 * for uid: the tree, share, share/ca-certs, the fixture and its certs, the fixture's
 * SystemTrustSettings.plist (a regular file), and EXEDIR must exist; share/ca-certs's distrust
 * and blocked, its ca-certificates.crt (a regular file), var, var/trust, var/trust/uid and
 * var/trust/uid/<uid> may be missing. 0, or -1 with err naming the first path that fails and the
 * rule it breaks. */
int standalone_tree_check(const char *tree, const char *exedir, long uid, char *err, size_t errlen);

/* What --standalone does with a trust-settings read (sec_export's result): SX_APPLY its records
 * (1), SX_NONE when the domain has none (0, errSecNoTrustSettings), SX_FAIL the run for any other
 * failure (-1: unlike production, which skips that domain, a run that can't read a domain's
 * Denies must not publish without them), SX_OOM when memory ran out (anything else). */
enum { SX_NONE, SX_APPLY, SX_FAIL, SX_OOM };
int standalone_export_action(int sec_export_rc);
#endif
