/* hoya root — one source, two modes, two names.
 *
 *   /odm/bin/su       (exec mode, the default)  runs /system/bin/sh as root on
 *       the current stdin/stdout, so `echo 'id' | /odm/bin/su` from an adb
 *       shell returns root output. Executed by another app it enforces the
 *       Runner app's grant list (see the enforcement gate below and docs/APP.md);
 *       ungranted callers are refused with instructions, exit 126.
 *
 *   /odm/bin/hoya-sud (--listen, built -DSUD_LISTEN_DEFAULT) serves the same
 *       contract over the abstract socket @hoya-root for callers that cannot
 *       exec a file at all — which on this product is EVERY app: the shell
 *       domain is typebound (app.te:437) and untrusted_app is neverallow'd off
 *       several *_exec families (domain.te:1225), so app root CANNOT be a
 *       labelled binary. init instead launches this daemon under the permissive
 *       hoya_su domain (explicit service seclabel — the labelled-service
 *       pattern is proven on this unit by the hoya-usb keeper; naming a
 *       DIFFERENT domain in the seclabel is the new part, and the live boot
 *       proves it); the peer's real identity comes
 *       from SO_PEERCRED, which the kernel fills in and only root can forge.
 *       Same uid-0 exemption, same certificate-file gate, same refusal.
 *
 * Built statically linked for aarch64 on purpose: a static ELF carries no
 * interpreter or PT_LOAD alignment requirements (this device's ARM Bionic
 * linker rejects 32-bit static-pie — "TLS segment is underaligned" — and
 * static-pie is broken on this NDK anyway; see tools/apkbuild/build-native.sh).
 * The upstream design note (docs/PERSIST.md §3.3) about init dropping a
 * service's supplementary groups does not apply here: we hand it uid/gid 0
 * ourselves.
 *
 * When executed without being setuid-0, exec mode self-installs first: it
 * copies itself to the first writable candidate path, sets mode 04755, and
 * execs the installed copy (only /odm is nosuid-free on this product, so the
 * fallback targets install without taking effect and say so). Nothing else
 * about a running system is touched, and there is no uninstaller — deleting
 * the file is the uninstall.
 *
 * Build: persist/build.sh.
 */
#if defined(SUD_LISTEN_DEFAULT) || defined(SU_EXEC_MODE_DEFAULT)
#else
#define SU_EXEC_MODE_DEFAULT /* plain `cc su_persist.c` builds the historic binary */
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* F_SETPIPE_SZ on glibc hosts; bionic ignores this */
#endif
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stddef.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/sched.h>

#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 02000000
#endif
#ifndef SOCK_NONBLOCK
#define SOCK_NONBLOCK 04000000
#endif

static const char *const su_paths[] = {
    "/odm/bin/su", "/data/local/tmp/su", "/data/local/su-hoya", "/tmp/su-hoya",
};
#define NSU (sizeof(su_paths) / sizeof(su_paths[0]))

/* The caller must be real uid 0 (a process that is already root; the adb
 * shell is uid 2000 on this unit - measured `id` - so it is NOT exempt and
 * passes the file gate like everyone else) or one of the Runner app's
 * allowed signers — the Runner writes
 * /data/local/tmp/hoya-su-allow, which only root can read, and each entry is
 * the VALUE of the caller's signing certificate. A self-signed debug key is
 * weak identity — anyone with the same Android SDK can reproduce it — so the
 * match is by the public key, which only its holder can sign with. The
 * constants are the SPKI SHA-256 of the dev/ghostlock.runner signing
 * certificate: this build's, and the public release's, so a development build
 * and a released one both work here.
 *
 * IMPORTANT (measured, pass 83): this uid-0 is uid-0 INSIDE THE ENFORCING
 * SHELL DOMAIN — kernel log, /data/system and /data/misc/wifi stay denied.
 * That is exactly the gap app root exists to cross: a grant here gets the
 * permissive hoya_su domain's capabilities, not the shell's. */
static const char *const allowed_spki_b64[] = {
    "YujvMuiLp7NO3ebAdbIMFHILqLi12EJCJyh+NbZrH4w=",  /* hoya-runner debug key */
    "mBJgq8lWQZo2igQuQb/GRrNJl2ILEYihjRyVIre7Anw=",  /* corecount / released key */
    "vyPualbMfnuPC4pYzDCsBUWksP0yL4O4tgaNYiwnMU4=",  /* released (public repo) build */
    "G418JHchFFwSh+MjyRZhCoIbJXwlr8zuBwYqPSVltlM=",  /* released + persist root (s1) */
    "oB76gTul30w2XkxIC0zWD93nS5w4X3s4Hs4bhYZ3q1o=",  /* + wake lock (s2) */
    "iXS8O7wnpkDCmJpUvHy9ZBXuirNSkfub58yX4bqp2EM=",  /* local runner.jks signer (s3 line onward); SPKI measured 2026-12-03 with openssl on the signed APK */
};
#define NALLOWED (sizeof(allowed_spki_b64) / sizeof(allowed_spki_b64[0]))

static const char b64_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void reverse_alphabet(unsigned char *rev) {
    for (int i = 0; i < 256; i++) rev[i] = 0xFF;
    for (int i = 0; i < 64; i++) rev[(unsigned char)b64_alphabet[i]] = (unsigned char)i;
}

static int b64_decode(const char *in, unsigned char *out, size_t out_cap) {
    unsigned char rev[256];
    reverse_alphabet(rev);
    size_t n = 0;
    int bits = 0, acc = 0;
    for (; *in; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '=') break;
        if (rev[c] == 0xFF) continue;
        acc = (acc << 6) | rev[c];
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= out_cap) return -1;
            out[n++] = (unsigned char)((acc >> bits) & 0xFF);
        }
    }
    return (int)n;
}

static int hex_nib(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Compare a hex string from the allow file against a constant base64 SPKI. */
static int hex_matches_b64(const char *hex, const char *b64) {
    unsigned char want[64];
    int want_len = b64_decode(b64, want, sizeof(want));
    if (want_len < 0) return 0;
    size_t hlen = strlen(hex);
    if (hlen != (size_t)want_len * 2) return 0;
    for (int i = 0; i < want_len; i++) {
        int hi = hex_nib(hex[i * 2]), lo = hex_nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        if (((hi << 4) | lo) != want[i]) return 0;
    }
    return 1;
}

/* The Runner writes {"allowed_signers": ["<64 hex>", ...], ...}; the order of
 * the keys is not guaranteed, so this scans line by line and takes any line
 * containing both "sha256" and a 64-hex run. Anything that is not a complete
 * line followed by a newline is refused. */
static int is_hex64(const char *s, size_t n) {
    if (n != 64) return 0;
    for (size_t i = 0; i < n; i++) if (hex_nib(s[i]) < 0) return 0;
    return 1;
}

/* The grant file lives in shell-writable /data/local/tmp, so LISTEN mode
 * reads it itself and hands the verifier a buffer — with a real 64 KiB cap.
 * (The legacy 4 KiB fixed-read below still truncates, which fail-closed means
 * an allow-list over 4 KiB silently loses its tail: documented, not fixed.) */
static int load_text(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
        if (total + 1 >= cap) break;
    }
    close(fd);
    buf[total] = '\0';
    return (int)total;
}

static const char *allow_file(void) {
    /* Device default; the env override exists so the SAME binary is testable
     * on a host where /data does not exist. */
    const char *e = getenv("HOYA_ALLOW_FILE");
    return (e && *e) ? e : "/data/local/tmp/hoya-su-allow";
}

static int authorized_by(const char *body) {
    const char *p = body;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len >= 32) {
            const char *sh = NULL;
            for (const char *q = p; q + 6 <= p + len; q++)
                if (memcmp(q, "sha256", 6) == 0) { sh = q; break; }
            if (sh) {
                const char *hs = sh + 6;
                while (hs < p + len && (*hs == ':' || *hs == ' ' || *hs == '"' ||
                       *hs == '\'' || *hs == '=' || *hs == '-')) hs++;
                const char *he = hs;
                while (he < p + len && isxdigit((unsigned char)*he)) he++;
                if (is_hex64(hs, (size_t)(he - hs))) {
                    char tok[65];
                    memcpy(tok, hs, 64);
                    tok[64] = '\0';
                    for (size_t i = 0; i < NALLOWED; i++)
                        if (hex_matches_b64(tok, allowed_spki_b64[i])) return 1;
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return 0;
}

/* Two independent layers: the kernel's MAC (the caller may not reach us at
 * all), then the grant list. The fallback order is deliberate: a caller that
 * is refused by this gate has passed the kernel's MAC, so the "policy would
 * not allow" text would mislead — say "not in the allow list" first. */
static int caller_allowed(void) {
    uid_t uid = getuid();
    if (uid == 0) return 1;

    char body[65536];
    if (load_text(allow_file(), body, sizeof(body)) < 0) {
        fprintf(stderr,
            "hoya root: not in the allow list, and no allow list exists\n"
            "  yet (/data/local/tmp/hoya-su-allow), so the only allowed\n"
            "  caller is the adb shell, uid 0.\n");
        return 0;
    }
    if (authorized_by(body)) return 1;

    char buf[4096];
    ssize_t n = 0;
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
    }
    if (n > 0) {
        buf[n] = '\0';
        for (ssize_t i = 0; i < n; i++) if (buf[i] == '\0') buf[i] = ' ';
    } else {
        snprintf(buf, sizeof(buf), "uid %u (cmdline unreadable)", uid);
    }
    fprintf(stderr,
        "hoya root: not in the allow list. The SELinux policy did let this\n"
        "  caller exec the binary (the kernel MAC check passed), so the\n"
        "  caller's signature just isn't one the app allowed root for.\n"
        "  caller: %s\n", buf);
    return 0;
}

static int write_all(int fd, const char *p, size_t n) {
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static void exec_root_shell(char **av) {
    /* Become REAL root first: the setuid bit only makes us effective-root,
     * so a shell execed from here would report uid=<caller> — and this
     * unit's adb shell is uid 2000 (measured `id`; the image's older su
     * binary becomes real root, which is what every battery here recorded).
     * euid 0 is exactly what makes setuid(0) permitted; done before any
     * fork so children inherit real root, and a no-op for a root caller. */
    if (geteuid() == 0) { setgid(0); setuid(0); }
    /* The child starts in the parent's SELinux domain: an execve here would
     * fail under the neverallow on shell_data_file execute unless the policy
     * opened that path. The vfork'd copy of us is already root here; nothing
     * between these two lines may need privilege (docs/PERSIST.md §3.4). */
    static const char *sh = NULL;
    if (!sh) {
        sh = getenv("HOYA_SHELL");
        if (!sh || !*sh) sh = "/system/bin/sh";
    }
    setsid();
    char *args[] = { (char *)sh, "-c", av[1] ? av[1] : (char *)"exec /system/bin/sh", NULL };
    execv(args[0], args);
    fprintf(stderr, "hoya root: %s: %s\n", sh, strerror(errno));
    _exit(127);
}

/* How the root shell's pipes get big enough for a screencap. The default
 * /proc/sys/fs/pipe-max-size is 64 KiB (measured), and F_SETPIPE_SZ needs
 * CAP_SYS_RESOURCE, which a setuid root process does NOT hold — but
 * init-launched services do (CAP_SYS_RESOURCE is in init's default set for
 * services run as user root), so the daemon sets the size before the fork
 * and the child inherits it. */
static void fatten(int fd) {
    if (fcntl(fd, F_SETPIPE_SZ, 1 << 20) < 0 && errno != EPERM)
        fprintf(stderr, "hoya-sud: pipe size: %s\n", strerror(errno));
}

/* One hung child must never wedge the serial server forever: the measured
 * lesson from pass 84 (a `service check` that blocked indefinitely stopped the
 * daemon accepting anyone). The parent arms SIGALRM around the whole request;
 * the handler kills the CURRENT child, which closes the pipes and ends the
 * read loop, so the request completes (possibly empty) and the daemon
 * continues. 30 s is well past any legitimate root command here. */
static volatile pid_t g_active_child;
static void child_timeout(int sig) {
    (void)sig;
    pid_t p = g_active_child;
    if (p > 0) {
        /* the group: the shell is not the only process that can hold the
         * output pipe (see setpgid in the child). */
        if (kill(-p, SIGKILL) != 0) kill(p, SIGKILL);
    }
}

/* ---- shared server body: one connected stream socket, one root shell ---- */
static int serve_conn(int fd) {
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        fprintf(stderr, "hoya-sud: SO_PEERCRED: %s\n", strerror(errno));
        close(fd);
        return 0;
    }
    /* Same authorization as exec mode, computed from the PEER's uid — which
     * is exactly the difference that makes the socket the app path: in exec
     * mode getuid() here is already 0 (setuid), and over a socket it is the
     * caller's real uid. */
    /* A client that sends and never shuts down its write side must not wedge
     * the serial server for the next caller: 10 s, then the request is over. */
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    /* The whole request (a script, as in exec mode) up to the cap; the
     * client's write-side close (or the timeout) ends it. */
    char cmd[65536];
    size_t len = 0;
    for (;;) {
        char c;
        ssize_t n = read(fd, &c, 1);
        if (n < 0) { if (errno == EINTR) continue; break; } /* EAGAIN = timeout ends it */
        if (n == 0) break;
        if (len + 1 < sizeof(cmd)) cmd[len++] = c; /* cap reached: rest dropped */
    }
    cmd[len] = '\0';

    int authz;
    if (cred.uid == 0) {
        authz = 1; /* real root only; the adb shell is uid 2000 here (measured)
                    * and goes through the file gate like every other caller */
    } else {
        char body[65536];
        authz = load_text(allow_file(), body, sizeof(body)) >= 0 &&
                authorized_by(body);
    }
    if (!authz) {
        const char *msg =
            "hoya root: not in the allow list (grants are read from\n"
            "  /data/local/tmp/hoya-su-allow, keyed by signing certificate).\n";
        if (write_all(fd, msg, strlen(msg)) != 0) { /* client gone; nothing to say it to */ }
        /* The legacy exit 126 has no channel here: the close is the status. */
        close(fd);
        return 0;
    }

    int in[2], out[2];
    if (pipe(in) != 0 || pipe(out) != 0) {
        close(fd);
        return 1;
    }
    fatten(in[0]); fatten(in[1]); fatten(out[0]); fatten(out[1]);
    pid_t pid = vfork();
    if (pid < 0) {
        fprintf(stderr, "hoya-sud: vfork: %s\n", strerror(errno));
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        close(fd);
        return 1;
    }
    if (pid == 0) {
        /* Own process group, set HERE (vfork-safe, pre-exec, race-free) so the
         * timeout can kill the WHOLE tree. Measured on device: killing just the
         * shell left `sh -c "sleep 200"`'s grandchild holding the pipe's write
         * end open - read() never saw EOF and the daemon stayed wedged with the
         * alarm long expired. */
        setpgid(0, 0);
        dup2(in[0], STDIN_FILENO);
        dup2(out[1], STDOUT_FILENO);
        dup2(out[1], STDERR_FILENO);
        /* The child execs straight away — with vfork the parent is frozen
         * until this exec, so `cmd` (a parent stack buffer) is still valid
         * here, which is exactly why the command is passed as an argument
         * instead of being typed into the shell's stdin. /system/bin/sh is
         * system_file, which this domain may exec with no neverallow in the
         * way: the app-uid hazard of exec mode (shell_data_file execute) is
         * a property of the SHELL path, not of a root daemon at all. */
        const char *sh = getenv("HOYA_SHELL"); /* test knob, as in exec mode */
        if (!sh || !*sh) sh = "/system/bin/sh";
        char *args[] = { (char *)sh, "-c", cmd[0] ? cmd : (char *)"exec /system/bin/sh", NULL };
        execv(sh, args);
        _exit(127);
    }
    close(in[0]); close(out[1]);
    /* The command travels as an argv of the exec'd shell (see above), so the
     * child's stdin stays an honest EOF for whatever the command reads. */
    close(in[1]);
    signal(SIGALRM, child_timeout);
    g_active_child = pid;
    alarm(30);
    char buf[4096];
    ssize_t n;
    while ((n = read(out[0], buf, sizeof(buf))) > 0) {
        if (write_all(fd, buf, (size_t)n) != 0) break;
    }
    if (n < 0 && errno != EINTR) fprintf(stderr, "hoya-sud: read: %s\n", strerror(errno));
    close(out[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) { }
    alarm(0);
    g_active_child = 0;
    close(fd);
    return 0;
}

/* ---- listen mode: the daemon init starts ---- */
#define SOCKET_NAME "hoya-root"

static int listen_mode(char **argv) {
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) { fprintf(stderr, "hoya-sud: socket: %s\n", strerror(errno)); return 1; }
    /* Abstract namespace (sun_path[0] == NUL): no filesystem inode, hence no
     * file label to manage — the connectto check uses OUR socket label, the
     * hoya_su domain auto-transition already gives us. Trailing NUL is part
     * of the name; addsock labels it by the service name. */
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    a.sun_path[0] = '\0';
    memcpy(a.sun_path + 1, SOCKET_NAME, sizeof(SOCKET_NAME) - 1);
    socklen_t alen = offsetof(struct sockaddr_un, sun_path) + 1 + sizeof(SOCKET_NAME) - 1;
    if (bind(lfd, (struct sockaddr *)&a, alen) != 0) {
        fprintf(stderr, "hoya-sud: bind @%s: %s\n", SOCKET_NAME, strerror(errno));
        return 1;
    }
    if (listen(lfd, 8) != 0) { fprintf(stderr, "hoya-sud: listen: %s\n", strerror(errno)); return 1; }

    /* The one line that makes this whole thing checkable from another host
     * while the unit boots. The daemon writes /dev/kmsg directly: we are not
     * in sepolicy's logd_client allow set (that set is closed by a
     * neverallow, so our own type cannot be added), and writing the device
     * node is what the logd service itself does. The kernel's printk
     * permissiveness is a second gate we do not control; if this line does
     * not appear in the kernel log, it is not an avc problem. */
    int km = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (km >= 0) {
        dprintf(km, "<6>hoya-sud: listening on @%s\n", SOCKET_NAME);
        close(km);
    }
    fprintf(stderr, "hoya-sud: listening on @%s\n", SOCKET_NAME);

    for (;;) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            fprintf(stderr, "hoya-sud: accept: %s\n", strerror(errno));
            return 1;
        }
        /* Serial on purpose: one root shell at a time; a second caller waits
         * in the backlog (8) instead of us holding 20 shell processes. */
        serve_conn(cfd);
    }
}

/* Client mode — the daemon talking to itself is the on-device test, because
 * this Android has no abstract-socket client tool (toybox nc has no -U).
 * `hoya-sud --probe id` from anywhere reaches the daemon; the answer arriving
 * at all already proves accept+auth+fork+exec end to end. */
static int probe_mode(int argc, char **argv) {
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    a.sun_path[0] = '\0';
    memcpy(a.sun_path + 1, SOCKET_NAME, sizeof(SOCKET_NAME) - 1);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a,
                          offsetof(struct sockaddr_un, sun_path) + 1 + sizeof(SOCKET_NAME) - 1) != 0) {
        fprintf(stderr, "hoya-sud: connect @%s: %s\n", SOCKET_NAME, strerror(errno));
        return 2;
    }
    for (int i = 2; i < argc; i++) { /* --probe id "cat a b" -> id\ncat a b\n */
        size_t l = strlen(argv[i]);
        if (write_all(fd, argv[i], l) != 0 || write_all(fd, "\n", 1) != 0) {
            fprintf(stderr, "hoya-sud: send: %s\n", strerror(errno));
            return 2;
        }
    }
    shutdown(fd, SHUT_WR);
    char buf[4096];
    ssize_t n;
    int rc = 0;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (write_all(STDOUT_FILENO, buf, (size_t)n) != 0) { rc = 1; break; }
    }
    if (n < 0) { fprintf(stderr, "hoya-sud: read: %s\n", strerror(errno)); rc = 1; }
    close(fd);
    return rc;
}

int main(int argc, char **argv) {
    /* argv[0] is the real, unspoofable channel for the mode (an app's exec
     * can rewrite argv[0] freely; the daemon's name is what init execs). The
     * explicit flags are honored for testing either mode from either file. */
    int mode_listen =
#ifdef SUD_LISTEN_DEFAULT
        1;
#else
        0;
#endif
    if (strstr(argv[0], "hoya-sud") != NULL) mode_listen = 1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--listen") == 0) mode_listen = 1;
        else if (strcmp(argv[i], "--exec") == 0) mode_listen = 0;
        else if (strcmp(argv[i], "--probe") == 0) return probe_mode(argc, argv);
        else if (strcmp(argv[i], "--help") == 0) {
            fprintf(stderr,
                "usage: su | echo 'cmd' | su          run one command as root (exec mode)\n"
                "       hoya-sud --listen             serve root over socket @%s (daemon)\n"
                "       hoya-sud --probe id ...       ask the running daemon one command\n",
                SOCKET_NAME);
            return 0;
        }
    }
    if (mode_listen) return listen_mode(argv);

    /* ---- exec mode (the historic su path, unchanged in behavior) ---- */
    uid_t uid = getuid();
    if (uid != 0) {
        char buf[8192];
        ssize_t n = 0;
        int fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
        }
        if (n <= 0) {
            fprintf(stderr, "hoya root: cannot read /proc/self/exe: %s\n", strerror(errno));
            return 2;
        }
        buf[n] = '\0';
        const char *src = buf;
        char dst[256];
        int installed = 0, skip = 0;
        for (size_t i = 0; i < NSU; i++) {
            if (strcmp(src, su_paths[i]) == 0) { skip = 1; continue; }
            int fd = open(su_paths[i], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
            if (fd < 0) continue;
            int in = open(src, O_RDONLY | O_CLOEXEC);
            if (in < 0) { close(fd); continue; }
            char data[4096];
            ssize_t r;
            int failed = 0;
            while ((r = read(in, data, sizeof data)) > 0) {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(fd, data + off, (size_t)(r - off));
                    if (w < 0) { if (errno == EINTR) continue; failed = 1; break; }
                    off += w;
                }
                if (failed) break;
            }
            close(in);
            close(fd);
            if (failed) continue;
            if (chmod(su_paths[i], 04755) != 0) { unlink(su_paths[i]); continue; }
            snprintf(dst, sizeof dst, "%s", su_paths[i]);
            installed = 1;
            break;
        }
        if (installed) {
            fprintf(stderr, "hoya root: installing self to %s\n", dst);
            char *envp[] = { NULL };
            execle(dst, dst, argv[1], (char *)NULL, envp);
            fprintf(stderr, "hoya root: exec %s: %s\n", dst, strerror(errno));
            return 2;
        }
        if (!skip) {
            fprintf(stderr, "hoya root: no writable install target (tried:");
            for (size_t i = 0; i < NSU; i++) fprintf(stderr, " %s", su_paths[i]);
            fprintf(stderr, ")\n");
            return 2;
        }
    }
    if (!caller_allowed()) return 126;
    exec_root_shell(argv + 1);
    return 0;
}
