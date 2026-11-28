/* su — persistent setuid root for hoya (Echo Show 15 Gen 1).
 *
 * Runs /system/bin/su sh as root on the current stdin/stdout, so
 * `echo 'id' | /odm/bin/su` from an adb shell returns root output.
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

int main(void) {
  if (getuid() != 0) {
    self_install();
    return 1; /* reached when the exec'd copy is still not root */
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
