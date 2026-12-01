/* su — persistent setuid root for hoya (Echo Show 15 Gen 1).
 *
 * Runs /system/bin/sh as root on the current stdin/stdout, so
 * `echo 'id' | /odm/bin/su` from an adb shell returns root output.
 * Executed by any other app it enforces the Runner app's grant list:
 * only packages the user allowed there (plus the adb shell, uid 0, and
 * the Runner itself) get a root shell; everything else is refused with
 * instructions, exit 126. See the enforcement gate below and docs/APP.md.
 * The aarch64 static-musl link is deliberate: it carries no PT_LOAD
 * alignment requirements, which is the format this device's ARM Bionic
 * linker rejects in 32-bit static-pie binaries ("TLS segment is
 * underaligned"), and it needs no interpreter to be present.
 *
 * When executed without being setuid-0 it self-installs first: it
 * copies itself to the first writable candidate path, sets mode 04755,
 * and execs the installed copy (only /odm is nosuid-free on this
 * product, so the fallback targets install without taking effect and
 * say so). Nothing else about a running system is touched; the rest
 * of the persistent setup (SELinux CIL, idme flags) is done by the
 * Runner app's "Persist root" action — see docs/PERSIST.md.
 *
 * Build: persist/build.sh  (zig cc, aarch64-linux-musl, static)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char *install_targets[] = {
    "/odm/bin/su",        /* nosuid-free on this product: setuid takes effect */
    "/data/local/tmp/su", /* works as a staging copy, but /data is nosuid */
    NULL,
};

/* Copy /proc/self/exe to dst (create/truncate), then chmod 04755.
 * Returns 0 on success. A same-content target is replaced anyway;
 * the writes are small and idempotent. */
static int copy_self(const char *dst) {
  int in = open("/proc/self/exe", O_RDONLY);
  if (in < 0) {
    return -1;
  }
  int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 04755);
  if (out < 0) {
    close(in);
    return -1;
  }
  char buf[65536];
  for (;;) {
    ssize_t n = read(in, buf, sizeof(buf));
    if (n == 0) {
      break;
    }
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      close(in);
      close(out);
      return -1;
    }
    ssize_t off = 0;
    while (off < n) {
      ssize_t w = write(out, buf + off, (size_t)(n - off));
      if (w < 0) {
        if (errno == EINTR) {
          continue;
        }
        close(in);
        close(out);
        return -1;
      }
      off += w;
    }
  }
  close(in);
  if (fsync(out) != 0) {
    close(out);
    return -1;
  }
  close(out);
  if (chmod(dst, 04755) != 0) {
    return -1;
  }
  return 0;
}

static int self_install(void) {
  for (int i = 0; install_targets[i]; i++) {
    struct stat st;
    if (stat(install_targets[i], &st) == 0 && S_ISREG(st.st_mode) &&
        (st.st_mode & S_ISUID) && st.st_uid == 0) {
      fprintf(stderr, "su: %s is already installed setuid-root; run it\n",
              install_targets[i]);
      return 0;
    }
    if (copy_self(install_targets[i]) == 0) {
      fprintf(stderr,
              "su: installed %s (mode 04755)%s\n", install_targets[i],
              strcmp(install_targets[i], "/odm/bin/su") == 0
                  ? ""
                  : " — but its filesystem is nosuid, so setuid only works from /odm");
      char *args[] = {(char *)install_targets[i], NULL};
      execv(install_targets[i], args);
      return 0; /* exec failed: the install message above is the report */
    }
  }
  fprintf(stderr, "su: cannot install (no writable target as uid %u)\n",
          getuid());
  return 1;
}

/* ---------------------------------------------------------------------
 * Enforcement gate. This binary is the policy point for root: the Runner
 * app's broker and this su share ONE store — root_grants.xml in the
 * Runner's private dir — and the ODM policy (odm_sepolicy.cil) puts every
 * caller who execs su into one dedicated permissive "su" domain, so the
 * kernel alone never decides that a package gets root.
 *
 * Always allowed: uid 0 (a root daemon), uid 2000 (the adb shell — the
 * documented admin path this root exists for), and the Runner app itself,
 * which must be able to write its own /odm files and answer other apps'
 * requests without recursing. Anyone else needs an explicit "always"
 * grant; everything else — unknown uid, missing store, read errors,
 * "deny", anything not "always" — is denied, loudly. Fail closed.
 */
#define RUNNER_PKG "dev.ghostlock.runner"
#define GRANTS_FILE "/data/data/" RUNNER_PKG "/shared_prefs/root_grants.xml"
#define PACKAGES_LIST "/data/system/packages.list"

static int slurp(const char *path, char *buf, size_t cap) {
  FILE *f = fopen(path, "re");
  if (!f) {
    return -1;
  }
  size_t n = 0;
  while (n + 1 < cap) {
    size_t r = fread(buf + n, 1, cap - 1 - n, f);
    if (r == 0) {
      break;
    }
    n += r;
  }
  fclose(f);
  buf[n] = '\0';
  return (int)n;
}

/* First field of the line in packages.list whose uid field matches. */
static int pkg_for_uid(char *list, uid_t uid, char *out, size_t cap) {
  char *line = list;
  while (line && *line) {
    char *nl = strchr(line, '\n');
    if (nl) {
      *nl = '\0';
    }
    unsigned u;
    char name[256];
    if (sscanf(line, "%255s %u", name, &u) == 2 && u == (unsigned)uid) {
      snprintf(out, cap, "%s", name);
      return 0;
    }
    line = nl ? nl + 1 : NULL;
  }
  return -1;
}

static int caller_allowed(void) {
  uid_t uid = getuid();
  if (uid == 0 || uid == 2000) {
    return 1;
  }
  static char pkg[256];
  static char buf[1 << 20];
  if (slurp(PACKAGES_LIST, buf, sizeof buf) < 0 ||
      pkg_for_uid(buf, uid, pkg, sizeof pkg) != 0) {
    fprintf(stderr, "su: denied — no package owns uid %u\n", uid);
    return 0;
  }
  if (strcmp(pkg, RUNNER_PKG) == 0) {
    return 1; /* the manager bootstraps its own writes */
  }
  if (slurp(GRANTS_FILE, buf, sizeof buf) < 0) {
    fprintf(stderr,
            "su: denied for %s — no grants recorded yet. Open GhostLock"
            " Runner and approve a request from this app.\n", pkg);
    return 0;
  }
  char needle[300];
  snprintf(needle, sizeof needle, "name=\"g_%s\">always<", pkg);
  if (strstr(buf, needle)) {
    return 1;
  }
  fprintf(stderr,
          "su: denied for %s — ask GhostLock Runner (Root for other apps)"
          " and choose Always, or ask it through the broker.\n", pkg);
  return 0;
}

int main(void) {
  if (geteuid() != 0) {
    self_install();
    return 1; /* reached when the exec'd copy is still not root */
  }
  if (!caller_allowed()) {
    return 126;
  }
  if (setresgid(0, 0, 0) != 0 || setresuid(0, 0, 0) != 0) {
    fprintf(stderr, "su: setres*id failed: %s\n", strerror(errno));
    return 1;
  }
  char *args[] = {"/system/bin/sh", NULL};
  char *env[] = {"PATH=/odm/bin:/sbin:/system/bin:/system/xbin", "HOME=/",
                 "TMPDIR=/data/local/tmp", NULL};
  execve("/system/bin/sh", args, env);
  fprintf(stderr, "su: exec /system/bin/sh failed: %s\n", strerror(errno));
  return 1;
}
