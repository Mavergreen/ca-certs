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
 * publishing. 0 on success, -1 with a message on stderr. */
int write_build(const char *outroot, const char *sub, const resolved *r, const char *inputs_text);

/* Removes OUTROOT/uid/<uid> under the same lock: renamed to uid/<uid>.tmp first, so a reader
 * sees either the whole tree or none. 0 when it is gone (or never existed), -1 with a message. */
int remove_uid(const char *outroot, int uid);

/* remove_uid, but only if still_gone(uid, ctx), asked under the lock, is 1: 0 keeps the dir
 * (returns 0), anything else keeps it and returns -1 (errno as still_gone left it). A writer of
 * uid/<uid> holds the same lock, so the answer can't go stale before the removal. */
int remove_uid_if(const char *outroot, int uid, int (*still_gone)(long uid, void *ctx), void *ctx);

/* The lock write_build and remove_uid take: OUTROOT/.lock, opened and exclusively flocked, for
 * work that must see current stand still (contract.c). The fd, to close when done; -1 with a message. */
int write_lock(const char *outroot);

/* Production's watchdog (the final review's I3): after secs seconds the process writes one stderr
 * line and exits 1, whatever it is doing (a keychain open that hangs included). Every publishing
 * step is a single rename under the lock, and a later run clears a dying run's *.tmp under that
 * lock, so dying at any point leaves each output's current as it was or as newly published. */
void watchdog_arm(unsigned secs);
#endif
