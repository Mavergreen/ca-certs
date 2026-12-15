#ifndef COMPILE_WRITE_H
#define COMPILE_WRITE_H
#include "resolve.h"

/* The spec's "Outputs". Under an exclusive flock on OUTROOT/.lock (created 0644): creates
 * OUTROOT/SUB's directories (under the lock, so remove_uid can't take them away mid-build), removes any
 * *.tmp left in OUTROOT/SUB by a crash, writes SUB/build-<n>.tmp/ (n = 1 + the largest existing
 * build-<n>, so at least 1) with format, keychain-anchors.pem, bundle-anchors.pem, deny and
 * inputs (INPUTS_TEXT verbatim), fsyncs each file and the directory, renames it to build-<n>,
 * points current at it by renaming a current.tmp symlink over current, and removes every build
 * but the new one and current's predecessor (a build that can't be removed is one stderr line,
 * and still 0: the publish succeeded). SUB is "system" or "uid/<n>". Directories are
 * chmod 0755 (OUTROOT only when this creates it) and files 0644, whatever the umask.
 * CA_CERTS_COMPILE_FAIL_AFTER=<file> (a test hook) stops after writing that file, without
 * publishing; CA_CERTS_COMPILE_HANG_AFTER=<file> (a test hook) hangs there, holding the lock, for
 * a test to kill. 0 on success, -1 with a message on stderr. */
int write_build(const char *outroot, const char *sub, const resolved *r, const char *inputs_text);

/* Removes OUTROOT/uid/<uid> under the same lock: renamed to uid/<uid>.tmp first, so a reader
 * sees either the whole tree or none. 0 when it is gone (or never existed), -1 with a message. */
int remove_uid(const char *outroot, int uid);

/* remove_uid, but only if still_gone(uid, ctx), asked under the lock, is 1: 0 keeps the dir
 * (returns 0), anything else keeps it and returns -1 (errno as still_gone left it). A writer of
 * uid/<uid> holds the same lock, so the answer can't go stale before the removal. */
int remove_uid_if(const char *outroot, int uid, int (*still_gone)(long uid, void *ctx), void *ctx);

/* How a name in OUTROOT/uid reads: 1 with *uid when it is a uid as the writer names it (its
 * decimal, no leading zero, at most 2147483647); 0 when it is a stray no writer makes and no
 * consumer reads (digits written otherwise, such as 0501, or any <name>.tmp a crash left); -1
 * for anything else ("." and ".."). */
int uid_dir_name(const char *name, long *uid);

/* Removes OUTROOT/uid/NAME, a stray (uid_dir_name 0), under the writer's lock: a <name>.tmp
 * outright, anything else renamed to <name>.tmp first, as remove_uid does. 0 when it is gone (or
 * never existed); -1 with a message, or with errno EINVAL when NAME is not a stray. */
int remove_uid_stray(const char *outroot, const char *name);

/* The lock write_build and remove_uid take: OUTROOT/.lock, opened and exclusively flocked, for
 * work that must see current stand still (contract.c). The fd, to close when done; -1 with a message. */
int write_lock(const char *outroot);

/* OUTROOT/.tmp-keychains, the root-only directory production copies a user's keychains into
 * before Security reads them. keychain_tmp_open takes the writer's lock, removes whatever is there
 * (a killed run's copies), makes it afresh (0700) and puts its path in dir: the lock's fd, to give
 * keychain_tmp_close, which removes the directory and releases the lock; -1 with errno (and
 * nothing held) when OUTROOT, the lock or the directory can't be made. keychain_tmp_clear removes
 * it under the lock, at the start of every production run: 0, or -1 with a message. */
int keychain_tmp_open(const char *outroot, char *dir, size_t n);
void keychain_tmp_close(const char *dir, int lockfd);
int keychain_tmp_clear(const char *outroot);

/* Runs path with argv (execv; the environment and stderr inherited) and waits at most secs
 * seconds: 0 with *status (as waitpid gives it) when it ended; 1 when it outran secs and was
 * killed (SIGKILL); -1 with errno when it couldn't be started or waited for. A child that can't
 * exec exits 127. While it runs, a firing watchdog kills it before the run exits. */
int run_limited(const char *path, char *const argv[], unsigned secs, int *status);

/* Seconds until the watchdog fires, or -1 when it isn't armed. */
long watchdog_left(void);

/* A user's child's wait status, read: CR_OK (exit 0), CR_STOP (exit CHILD_STOP_RUN: a user's file
 * couldn't be read, so the run stops), CR_USAGE (exit 2: it rejected its arguments), CR_NOEXEC
 * (exit 127: run_limited couldn't exec it), CR_FAILED (any other exit), or CR_DIED (a signal). */
#define CHILD_STOP_RUN 3
enum { CR_OK, CR_FAILED, CR_STOP, CR_USAGE, CR_DIED, CR_NOEXEC };
int child_result(int wait_status);

/* The number of the build OUTROOT/SUB/current names (build-<n>), or 0 when there is none. */
long current_build(const char *outroot, const char *sub);

/* Removes what a killed writer left in OUTROOT/SUB (each *.tmp), under the writer's lock; the
 * published builds and current stay. 0 (also when SUB doesn't exist), or -1 with a message. */
int discard_partial(const char *outroot, const char *sub);

/* Production's watchdog: after secs seconds the process writes one stderr
 * line and exits 1, whatever it is doing (a keychain open that hangs included). Every publishing
 * step is a single rename under the lock, and a later run clears a dying run's *.tmp under that
 * lock, so dying at any point leaves each output's current as it was or as newly published. */
void watchdog_arm(unsigned secs);
#endif
