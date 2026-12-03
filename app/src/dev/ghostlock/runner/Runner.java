package dev.ghostlock.runner;

import android.content.Context;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.Charset;

/** Drives the ghostpw payload and the root command mailbox it leaves behind. */
final class Runner {

    interface Log {
        void line(String s);
    }

    /** Env for the slide_dep root path. */
    private static final String[][] EXPLOIT_ENV = {
            {"GHOST_STAGE", "slide_dep"},
            {"GHOST_WAITER_CORE", "2"},
            {"GHOST_PARK", "1"},
            {"GHOST_FOPS_TRUE", "1"},
            // hoya boots with KASLR off (slide=0 measured on every observed
            // boot; the payload's KIMAGE_TEXT_BASE is the runtime base).
            // Seeding it skips the slide/heap-leak stage, whose scan misses
            // often: that scan, not the trigger, is what produced most
            // "root failed" rounds (measured 2026-11-28: attempts stop at
            // 'slide_dep cfi miss'). The payload treats this seed as done.
            {"GHOST_KASLR_BASE", "0xffffffc010080000"},
    };

    /** Host adb public key baked in at build time, installed into
     *  /data/misc/adb/adb_keys. Deliberately EMPTY in the public tree: the
     *  key identifies a person's machine, so every user pastes their own
     *  (long-press-free text field on the main screen). A private build may
     *  bake one here; until a key exists in either place, the app installs
     *  none. */
    static final String ADB_PUBKEY = "";

    /** Optional user-supplied host adb public key, edited from the UI. When
     *  unset, ADB_PUBKEY (the build-time key) is used. Any host that can
     *  paste its own ~/.android/adbkey.pub can authorize itself after a root
     *  run — which is what a power cycle otherwise makes impossible: a fresh
     *  boot drops the session root that could have installed the key, and
     *  installing a key needs exactly that root. */
    static final String PREFS = "ghost_prefs";
    static final String KEY_ADB_PUBKEY = "adb_pubkey";

    /** Stored key exactly as entered ("" = built-in key). */
    static String adbPubKeyRaw(Context ctx) {
        String v = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_ADB_PUBKEY, "");
        return v == null ? "" : v;
    }

    /** The key line to install: first whitespace-separated token of the
     *  stored key (so pasting the whole adbkey.pub, comment included, is
     *  fine), or the built-in line when nothing is stored. */
    static String adbPubKey(Context ctx) {
        String raw = adbPubKeyRaw(ctx).trim();
        if (!raw.isEmpty()) {
            return raw.split("\\s+")[0];
        }
        return ADB_PUBKEY;
    }

    static void setAdbPubKey(Context ctx, String key) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(KEY_ADB_PUBKEY, key == null ? "" : key).apply();
    }

    /**
     * Installs the current host key into /data/misc/adb/adb_keys through
     * ghost_rootd. Idempotent: appends only when the exact line is absent,
     * then fixes mode/owner (0640 root:root, adbd's requirement). Returns
     * true only when the daemon confirmed the write.
     */
    static boolean installAdbPubKey(Context ctx) {
        String token = adbPubKey(ctx);
        if (token.isEmpty()) {
            return false; // no key configured; nothing to install
        }
        String script = "f=/data/misc/adb/adb_keys; mkdir -p /data/misc/adb 2>/dev/null; "
                + "grep -qxF '" + token + "' $f 2>/dev/null || printf '%s\\n' '" + token + "' >> $f; "
                + "chmod 640 $f; chown 0:0 $f; echo ADBKEY-OK";
        try {
            return rootExec(ctx, script, 8_000).indexOf("ADBKEY-OK") >= 0;
        } catch (Exception e) {
            return false;
        }
    }

    static final int EXPLOIT_TIMEOUT_MS = 300_000;
    static final String RUN_LOG = "ghost_run.log";
    /** Max bytes of one mailbox script. ghost_rootd accepts 64 KiB; this
     *  keeps a single command line well inside the network shell's limit. */
    static final int MAX_CMD_BYTES = 4000;

    /** True when the script fits one mailbox write. */
    static boolean fitsMailbox(String script) {
        return script.getBytes(Charset.forName("UTF-8")).length <= MAX_CMD_BYTES;
    }

    /**
     * Persistent-root probe: can THIS process use /odm/bin/su? The ODM
     * policy decides, per SELinux domain: the shipped CIL allows the adb
     * shell only, so from the app this fails and nothing pretends
     * otherwise. An ODM policy update that adds app domains makes this
     * succeed with no further code change — this probe is the app's only
     * persistent-root path, and it is always measured, never assumed.
     * Cached per process.
     */
    private static volatile Boolean suRoot;

    static boolean suRootAvailable() {
        Boolean cached = suRoot;
        if (cached != null) {
            return cached;
        }
        boolean ok = false;
        try {
            Process p = new ProcessBuilder("/odm/bin/su").redirectErrorStream(true).start();
            p.getOutputStream().write("id\nexit\n".getBytes("UTF-8"));
            p.getOutputStream().close();
            ok = readChild(p).indexOf("uid=0") >= 0;
        } catch (Exception ignored) {
        }
        suRoot = ok;
        return ok;
    }

    /**
     * Runs one script through the persistent-root su (stdin is su's shell;
     * it ignores argv — see findings). Only call after suRootAvailable().
     */
    static String suExec(String script) throws IOException, InterruptedException {
        Process p = new ProcessBuilder("/odm/bin/su").redirectErrorStream(true).start();
        java.io.OutputStream os = p.getOutputStream();
        os.write((script + "\nexit\n").getBytes("UTF-8"));
        os.close();
        String out = readChild(p);
        p.waitFor();
        return out;
    }

    /**
     * The S3n2 root daemon (/odm/bin/hoya-sud --listen) over the ABSTRACT
     * socket @hoya-root — the app-reachable root channel on this product,
     * where app exec-transition is closed by two neverallow families (see
     * persist/odm_sepolicy.cil). The protocol is deliberately identical to
     * piping a script into su: write the script, half-close the write side,
     * read until EOF. WHO may be root is decided by the daemon itself
     * (SO_PEERCRED against the same allow list su reads); the connect
     * succeeding only means the kernel policy lets this domain reach that
     * socket. Cached per process, like suRoot.
     */
    private static volatile Boolean sudRoot;

    static boolean sudRootAvailable() {
        Boolean cached = sudRoot;
        if (cached != null) {
            return cached;
        }
        boolean ok = false;
        try {
            ok = sudExec("id", 5_000).indexOf("uid=0") >= 0;
        } catch (Exception e) {
            // One line of measured why, not a swallowed guess: EACCES = the
            // kernel MAC refused connectto; ENOENT = no daemon listening.
            android.util.Log.i("GhostSvc", "sud probe: " + e);
        }
        sudRoot = ok;
        return ok;
    }

    static String sudExec(final String script, final long timeoutMs) throws IOException {
        final android.net.LocalSocket s = new android.net.LocalSocket();
        try {
            s.connect(new android.net.LocalSocketAddress("hoya-root",
                    android.net.LocalSocketAddress.Namespace.ABSTRACT));
            s.getOutputStream().write((script + "\n").getBytes("UTF-8"));
            s.shutdownOutput();
            /* LocalSocket.setSocketTimeout is API 30, and a bare blocking read
             * ignores any deadline loop (measured the consequence on device: a
             * wedged daemon wedged this thread too). So the read lives on a
             * helper and the deadline is enforced by join(); passing the
             * deadline closes the socket, which unblocks the helper. */
            final java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
            final Throwable[] readError = new Throwable[1];
            Thread reader = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        byte[] b = new byte[4096];
                        int n;
                        while ((n = s.getInputStream().read(b)) > 0) {
                            buf.write(b, 0, n);
                            if (buf.size() > 262144) {
                                break;
                            }
                        }
                    } catch (Throwable t) {
                        readError[0] = t; // normal when we close on timeout
                    }
                }
            }, "sud-read");
            reader.setDaemon(true);
            reader.start();
            try {
                reader.join(Math.max(1_000L, timeoutMs));
            } catch (InterruptedException ignored) {
            }
            if (reader.isAlive()) {
                throw new IOException("root daemon gave no answer within "
                        + timeoutMs + "ms");
            }
            if (readError[0] != null) {
                throw new IOException(readError[0]);
            }
            return new String(buf.toByteArray(), "UTF-8");
        } finally {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }

    /**
     * Runs one script on whichever root exists, cheapest and most
     * deterministic first: the root daemon over @hoya-root; else the
     * exploit daemon this boot's run left (older images without S3n2);
     * else the persistent-root su if the ODM policy grants EXEC to this
     * domain (the adb shell today — apps are neverallow'd out of it).
     * One place asks, everywhere answers.
     */
    static String rootExec(Context ctx, String script, long timeoutMs) throws Exception {
        if (sudRootAvailable()) {
            return sudExec(script, timeoutMs);
        }
        if (channelAnswersAsRoot(ctx, 3_000)) {
            return rootCmd(ctx, script, timeoutMs);
        }
        if (suRootAvailable()) {
            return suExec(script);
        }
        throw new IOException("no root channel: no answer from the root daemon"
                + " (@hoya-root), no exploit-daemon channel, and the ODM policy"
                + " does not let this app exec /odm/bin/su");
    }

    /** Up to 256 KiB of a child's merged output, stopping at EOF or 15 s. */
    private static String readChild(Process p) {
        try {
            java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
            byte[] b = new byte[4096];
            long deadline = System.currentTimeMillis() + 15_000;
            int n;
            while (System.currentTimeMillis() < deadline
                    && (n = p.getInputStream().read(b)) > 0) {
                buf.write(b, 0, n);
                if (buf.size() > 262144) {
                    break;
                }
            }
            return new String(buf.toByteArray(), "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    /** A command that timed out and may still be running in ghost_rootd. */
    private static boolean outstanding;
    private static long outstandingBase;

    private Runner() {
    }

    static File runLog(Context ctx) {
        return new File(Payload.dir(ctx), RUN_LOG);
    }

    /** Set oom_score_adj to the value the spray counts are calibrated for. */
    static void matchDiagOomAdj() {
        try {
            java.io.FileOutputStream f = new java.io.FileOutputStream(
                    "/proc/self/oom_score_adj");
            try {
                f.write("200".getBytes("UTF-8"));
            } finally {
                f.close();
            }
        } catch (Exception ignored) {
        }
    }

    /**
     * Starts ghostpw with stdout/stderr redirected to files/ghost_run.log.
     * Nothing is streamed while it runs: the exploit is timing sensitive and
     * per-line UI/file work measurably perturbs it. Returns the Process.
     */
    static Process startExploit(Context ctx) throws IOException {
        matchDiagOomAdj();
        File bin = Payload.binary(ctx);
        File work = Payload.dir(ctx);
        File log = runLog(ctx);

        ProcessBuilder pb = new ProcessBuilder(bin.getAbsolutePath());
        pb.directory(work);
        pb.redirectErrorStream(true);
        pb.redirectOutput(ProcessBuilder.Redirect.appendTo(log));
        pb.environment().put("GHOST_ROOTDIR", work.getAbsolutePath());
        for (String[] kv : EXPLOIT_ENV) {
            pb.environment().put(kv[0], kv[1]);
        }
        return pb.start();
    }

    /** Last non-empty line of the run log, ANSI escapes stripped. */
    static String lastLogLine(Context ctx) {
        File log = runLog(ctx);
        if (!log.exists()) {
            return "";
        }
        try {
            RandomAccessFile f = new RandomAccessFile(log, "r");
            try {
                long len = f.length();
                long start = Math.max(0, len - 8192);
                f.seek(start);
                byte[] raw = new byte[(int) (len - start)];
                f.readFully(raw);
                String tail = new String(raw, Charset.forName("UTF-8"));
                String[] lines = tail.split("\n");
                for (int i = lines.length - 1; i >= 0; i--) {
                    String s = stripAnsi(lines[i]).trim();
                    if (!s.isEmpty()) {
                        return s.length() > 160 ? s.substring(s.length() - 160) : s;
                    }
                }
            } finally {
                f.close();
            }
        } catch (Exception ignored) {
        }
        return "";
    }

    /** Size of ghost_run.log, or -1 when absent. */
    static long runLogLength(Context ctx) {
        File log = runLog(ctx);
        return log.exists() ? log.length() : -1L;
    }

    /**
     * Last maxLines lines of the run log, ANSI stripped, oldest first. Reads
     * only the final 256 KB so a large log doesn't stall the refresh thread.
     */
    static String runLogTail(Context ctx, int maxLines) {
        File log = runLog(ctx);
        if (!log.exists()) {
            return "";
        }
        try {
            RandomAccessFile f = new RandomAccessFile(log, "r");
            try {
                long len = f.length();
                long start = Math.max(0, len - 262144);
                f.seek(start);
                byte[] raw = new byte[(int) (len - start)];
                f.readFully(raw);
                String[] all = new String(raw, Charset.forName("UTF-8")).split("\n");
                int from = Math.max(0, all.length - maxLines);
                StringBuilder sb = new StringBuilder();
                for (int i = from; i < all.length; i++) {
                    sb.append(stripAnsi(all[i])).append('\n');
                }
                return sb.toString();
            } finally {
                f.close();
            }
        } catch (Exception e) {
            return "";
        }
    }

    static String stripAnsi(String s) {
        return s == null ? "" : s.replaceAll("\\x1b\\[[0-9;]*m", "");
    }

    static boolean channelAnswersAsRoot(Context ctx, long timeoutMs) {
        try {
            String out = rootCmd(ctx, "id", timeoutMs);
            return out.contains("uid=0");
        } catch (Exception e) {
            return false;
        }
    }

    /** True when ghost_rootd has written its ROOTED marker. */
    static boolean rootMarkerExists(Context ctx) {
        return new File(Payload.dir(ctx), "ROOTED").exists();
    }

    /** PID recorded by our ghost_rootd, or -1. */
    static int rootDaemonPid(Context ctx) {
        File pidFile = new File(Payload.dir(ctx), "rootd.pid");
        if (!pidFile.exists()) {
            return -1;
        }
        try {
            RandomAccessFile f = new RandomAccessFile(pidFile, "r");
            String s;
            try {
                s = f.readLine();
            } finally {
                f.close();
            }
            return Integer.parseInt(s.trim());
        } catch (Exception e) {
            return -1;
        }
    }

    /** Wipe root marker files when boot_id changes. */
    static void wipeStaleStateIfNewBoot(Context ctx) {
        try {
            File dir = Payload.dir(ctx);
            File bootFile = new File(dir, "boot_id.txt");
            String cur = readFile(new File("/proc/sys/kernel/random/boot_id"));
            String prev = readFile(bootFile);
            if (cur.length() == 0) {
                return;
            }
            if (prev.length() == 0) {
                // No boot record. If a root marker exists, the record was
                // lost and the marker may be from an earlier boot.
                if (new File(dir, "ROOTED").exists()
                        || new File(dir, "rootd.pid").exists()) {
                    for (String n : new String[]{"rootcmd", "rootout",
                            "rootd.pid", "ROOTED", "exploit_status.txt"}) {
                        new File(dir, n).delete();
                    }
                }
                writeFile(bootFile, cur);
                return;
            }
            if (cur.equals(prev)) {
                return;
            }
            // Boot changed: everything root-related is genuinely stale:
            // a daemon from the previous boot cannot survive a reboot.
            for (String n : new String[]{"rootcmd", "rootout", "rootd.pid",
                    "ROOTED", "exploit_status.txt"}) {
                new File(dir, n).delete();
            }
            writeFile(bootFile, cur);
        } catch (Exception ignored) {
        }
    }

    /** Read a file via stream; /proc entries report length 0. */
    private static String readFile(File f) {
        try {
            java.io.FileInputStream in = new java.io.FileInputStream(f);
            try {
                java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                byte[] chunk = new byte[512];
                int n;
                while ((n = in.read(chunk)) > 0) {
                    buf.write(chunk, 0, n);
                }
                return new String(buf.toByteArray(), "UTF-8").trim();
            } finally {
                in.close();
            }
        } catch (Exception e) {
            return "";
        }
    }

    private static void writeFile(File f, String s) {
        try {
            java.io.FileOutputStream o = new java.io.FileOutputStream(f, false);
            o.write(s.getBytes("UTF-8"));
            o.close();
        } catch (Exception ignored) {
        }
    }

    /** Writes a script to files/rootcmd and waits for ghost_rootd output. */
    static synchronized String rootCmd(Context ctx, String script, long timeoutMs)
            throws IOException, InterruptedException {
        byte[] body = script.getBytes("UTF-8");
        if (body.length > MAX_CMD_BYTES) {
            throw new IOException("command too long (max " + MAX_CMD_BYTES + " bytes)");
        }
        File dir = Payload.dir(ctx);
        File cmd = new File(dir, "rootcmd");
        File out = new File(dir, "rootout");

        // ghost_rootd runs one command at a time and reports completion
        // with [rc=]. A command that timed out may still be running, and
        // its [rc=] would otherwise be read as this command's result.
        if (outstanding) {
            long drainUntil = System.currentTimeMillis() + 5_000;
            while (true) {
                if (out.length() < outstandingBase) {
                    // rootout was truncated: a new daemon started.
                    outstanding = false;
                    break;
                }
                if (readAppended(out, outstandingBase).indexOf("[rc=") >= 0) {
                    outstanding = false;
                    break;
                }
                if (System.currentTimeMillis() >= drainUntil) {
                    throw new IOException("previous root command is still running");
                }
                Thread.sleep(300);
            }
        }

        final long baseLen = out.exists() ? out.length() : 0L;

        // ghost_rootd renames rootcmd away before reading it, so a rename
        // into place is atomic on both sides: the daemon never sees a
        // half-written script and never truncates one the app is writing.
        File tmp = new File(dir, "rootcmd.tmp");
        FileOutputStream os = new FileOutputStream(tmp, false);
        try {
            os.write(body);
            if (!script.endsWith("\n")) {
                os.write('\n');
            }
            os.flush();
        } finally {
            os.close();
        }
        if (!tmp.renameTo(cmd)) {
            // Leave the temp file for the next attempt rather than
            // executing a script the daemon cannot see.
            throw new IOException("cannot hand off rootcmd");
        }

        long deadline = System.currentTimeMillis() + timeoutMs;
        StringBuilder sb = new StringBuilder();
        while (System.currentTimeMillis() < deadline) {
            Thread.sleep(300);
            sb.setLength(0);
            sb.append(readAppended(out, baseLen));
            if (sb.indexOf("[rc=") >= 0) {
                return sb.toString();
            }
        }
        outstanding = true;
        outstandingBase = baseLen;
        return sb.toString();
    }

    /** Contents of f appended after offset `from`, or "" if unreadable. */
    private static String readAppended(File f, long from) {
        try {
            if (!f.exists()) {
                return "";
            }
            RandomAccessFile r = new RandomAccessFile(f, "r");
            try {
                long len = r.length();
                if (len <= from) {
                    return "";
                }
                r.seek(from);
                byte[] raw = new byte[(int) (len - from)];
                r.readFully(raw);
                return new String(raw, Charset.forName("UTF-8"));
            } finally {
                r.close();
            }
        } catch (Exception e) {
            return "";
        }
    }
}
