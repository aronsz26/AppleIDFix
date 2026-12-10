// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// adds the roots iOS 6 is missing for today's apple and cloudflare servers to the system trust store,
// the same rows an installed root profile writes. only rows that are not there yet are added, and only
// those are removed again on uninstall (a root profile the user installed stays untouched).
//   aif-roots add | remove | status
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <notify.h>
#include "roots_data.h"

#define DB "/var/Keychains/TrustStore.sqlite3"
#define STATE_DIR "/var/lib/appleidfix"
#define STATE STATE_DIR "/roots-added"

static void hex(const unsigned char *b, int n, char *out) {
    for (int i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
}

static int has(sqlite3 *db, const aif_root *r) {
    sqlite3_stmt *st;
    int found = 0;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM tsettings WHERE sha1 = ?", -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_blob(st, 1, r->sha1, 20, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) found = 1;
    sqlite3_finalize(st);
    return found;
}

static int add(sqlite3 *db) {
    mkdir(STATE_DIR, 0755);
    FILE *f = fopen(STATE, "a");
    if (!f) { perror(STATE); return 1; }
    int added = 0, n = sizeof AIF_ROOTS / sizeof AIF_ROOTS[0];
    for (int i = 0; i < n; i++) {
        const aif_root *r = &AIF_ROOTS[i];
        int h = has(db, r);
        if (h < 0) { fprintf(stderr, "db error: %s\n", sqlite3_errmsg(db)); fclose(f); return 1; }
        if (h) { printf("have  %s\n", r->name); continue; }
        sqlite3_stmt *st;
        if (sqlite3_prepare_v2(db, "INSERT INTO tsettings (sha1, subj, tset, data) VALUES (?, ?, ?, ?)", -1, &st, NULL) != SQLITE_OK) {
            fprintf(stderr, "db error: %s\n", sqlite3_errmsg(db)); fclose(f); return 1;
        }
        sqlite3_bind_blob(st, 1, r->sha1, 20, SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, r->subj, r->subj_n, SQLITE_STATIC);
        sqlite3_bind_blob(st, 3, r->tset, r->tset_n, SQLITE_STATIC);
        sqlite3_bind_blob(st, 4, r->data, r->data_n, SQLITE_STATIC);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) { fprintf(stderr, "insert %s: %s\n", r->name, sqlite3_errmsg(db)); continue; }
        char hx[41];
        hex(r->sha1, 20, hx);
        fprintf(f, "%s\n", hx);
        printf("added %s\n", r->name);
        added++;
    }
    fclose(f);
    printf("%d added\n", added);
    return 0;
}

static int remove_ours(sqlite3 *db) {
    FILE *f = fopen(STATE, "r");
    if (!f) { printf("nothing to remove\n"); return 0; }
    char line[64];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (strlen(line) != 40) continue;
        unsigned char sha1[20];
        for (int i = 0; i < 20; i++) sscanf(line + 2 * i, "%2hhx", &sha1[i]);
        sqlite3_stmt *st;
        if (sqlite3_prepare_v2(db, "DELETE FROM tsettings WHERE sha1 = ?", -1, &st, NULL) != SQLITE_OK) continue;
        sqlite3_bind_blob(st, 1, sha1, 20, SQLITE_STATIC);
        if (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db)) n++;
        sqlite3_finalize(st);
    }
    fclose(f);
    unlink(STATE);
    printf("%d removed\n", n);
    return 0;
}

static int status(sqlite3 *db) {
    int n = sizeof AIF_ROOTS / sizeof AIF_ROOTS[0];
    for (int i = 0; i < n; i++) printf("%-24s %s\n", AIF_ROOTS[i].name, has(db, &AIF_ROOTS[i]) == 1 ? "present" : "missing");
    return 0;
}

// first install: the tweak is active right away, and the public per-device anisette needs a device id
// before anyone opens the settings. create the prefs with a random id (nothing personal in it), only if
// there is no prefs file yet, owned by mobile so Preferences can still write it.
#ifndef PREFS
#define PREFS "/var/mobile/Library/Preferences/com.aronsz26.appleidfix.plist"
#endif
static int prefs_init(void) {
    struct stat st;
    if (stat(PREFS, &st) == 0) { printf("prefs exist, left alone\n"); return 0; }
    unsigned char r[16];
    char hex[33];
    arc4random_buf(r, sizeof r);
    for (int i = 0; i < 16; i++) snprintf(hex + 2 * i, 3, "%02x", r[i]);
    const char *tmp = PREFS ".aif-tmp";
    FILE *f = fopen(tmp, "w");
    if (!f) { fprintf(stderr, "cannot write %s\n", tmp); return 1; }
    fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
               "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
               "<plist version=\"1.0\">\n<dict>\n\t<key>deviceID</key>\n\t<string>%s</string>\n</dict>\n</plist>\n", hex);
    fclose(f);
    chown(tmp, 501, 501);
    chmod(tmp, 0644);
    if (rename(tmp, PREFS) != 0) { unlink(tmp); fprintf(stderr, "cannot create %s\n", PREFS); return 1; }
    printf("prefs created with a device id\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: aif-roots add|remove|status|notify <name>|prefs-init\n"); return 2; }
    if (!strcmp(argv[1], "prefs-init")) return prefs_init();
    // dev helper: post one of our own darwin notifications (iOS 6 has no notifyutil)
    if (!strcmp(argv[1], "notify")) {
        const char *pre = "com.aronsz26.appleidfix/";
        if (argc < 3 || strncmp(argv[2], pre, strlen(pre))) { fprintf(stderr, "only %s*\n", pre); return 2; }
        return notify_post(argv[2]) ? 1 : 0;
    }
    sqlite3 *db;
    if (sqlite3_open(DB, &db) != SQLITE_OK) { fprintf(stderr, "cannot open %s\n", DB); return 1; }
    sqlite3_busy_timeout(db, 5000);
    int r = !strcmp(argv[1], "add") ? add(db) : !strcmp(argv[1], "remove") ? remove_ours(db) : status(db);
    sqlite3_close(db);
    return r;
}
