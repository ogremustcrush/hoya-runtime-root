package dev.ghostlock.runner;

import android.content.Context;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.Charset;
import java.security.MessageDigest;

/**
 * "Persist root": turns a runtime root into a root that survives reboot.
 *
 * Two independent effects, both idempotent, both safe to repeat:
 *
 * 1. Flags — sets the idme {@code fos_flags} ADB bit so adbd listens on
 *    TCP 5555 from every boot (the bit the device itself documents as
 *    "ADB"; the adb-root and verity bits in the public FireTV tables are
 *    inert on this product — we measured them).
 * 2. /odm — installs the setuid {@code su} (assets/su, built by
 *    persist/build.sh) into /odm/bin and installs the ODM SELinux CIL
 *    that lets the adb shell execute it, then removes the precompiled
 *    policy pair so init compiles the policy from sources and picks the
 *    CIL up (adding the CIL while the precompiled pair still hash-matches
 *    is a no-op — measured). /odm on this product is verity-free and
 *    nosuid-free, which is what makes both of those writes possible and
 *    what makes the setuid bit take effect.
 *
 * /odm is a raw partition whose GPT node boots read-only at the kernel
 * level; {@code blockdev --setrw} (which needs real root) clears it. If
 * the rw remount of the mounted filesystem ever fails on a given unit,
 * the whole flow is available as a full-partition image instead —
 * see docs/PERSIST.md.
 */
final class Persist {

    static final String SU_ASSET = "su";
    static final String SU_STAGED = "su-persist";
    static final String BACKUP = "/data/local/tmp/hoya-odm-backup.bin";

    private Persist() {
    }

    /** Extract assets/su into the app files dir; returns the staged path. */
    static File stageSu(Context ctx) throws IOException {
        File out = new File(Payload.dir(ctx), SU_STAGED);
        byte[] want = sha256(ctx.getAssets().open(SU_ASSET), true);
        if (!out.exists() || !java.util.Arrays.equals(want, sha256File(out))) {
            InputStream in = ctx.getAssets().open(SU_ASSET);
            OutputStream os = new FileOutputStream(out);
            try {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) {
                    os.write(buf, 0, n);
                }
            } finally {
                os.close();
                in.close();
            }
        }
        if (!out.setExecutable(true, false)) {
            throw new IOException("cannot chmod +x " + out);
        }
        return out;
    }

    /**
     * Ordered scripts for one "Persist root" run. Each fits one mailbox
     * write (Runner.rootCmd). Every script is idempotent; rerunning the
     * action after a partial failure resumes cleanly.
     */
    static String[] steps(Context ctx) {
        String suPath;
        try {
            suPath = stageSu(ctx).getAbsolutePath();
        } catch (IOException e) {
            suPath = null;
        }
        String suSha = suPath == null ? "" : hex(sha256File(new File(suPath)));
        String idme = "/vendor/bin/idme";
        return new String[] {
            // 1) ADB flag: keep the current value, OR in bit 0x1. idme
            //    prints "0x3"-style or bare digits depending on version;
            //    stripping the prefix and re-reading as hex is correct for
            //    both because values are always written hex-first.
            "v=$(" + idme + " print 2>/dev/null | sed -n 's/^fos_flags:[ ]*//p'"
                    + " | head -1 | tr -dc '0-9a-fA-F'); [ -n \"$v\" ] || v=0;"
                    + " " + idme + " fos_flags $(( 0x$v | 1 )) &&"
                    + " { echo \"fos_flags now:\"; " + idme + " print | grep fos_flags; }",
            // 2) One-time backup of the current ODM before anything changes.
            "[ -f " + BACKUP + " ] && { echo 'backup already present: " + BACKUP
                    + " (kept)'; exit 0; };"
                    + " dd if=/dev/block/odm of=" + BACKUP + " bs=8388608 count=1 2>&1"
                    + " && sha256sum " + BACKUP,
            // 3) The install. Idempotent; exits 0 early when already done.
            suPath == null
                    ? "echo 'su payload missing — reinstall the APK'; exit 1"
                    : "if [ -f /odm/etc/selinux/odm_sepolicy.cil ] && [ -u /odm/bin/su ]; then"
                    + " echo 'already-persisted: /odm/bin/su and CIL present'; exit 0; fi;"
                    + " blockdev --setrw /dev/block/odm || exit 1;"
                    + " mount -o remount,rw /odm || { echo 'remount rw failed"
                    + " — use the full-image path in docs/PERSIST.md'; exit 1; };"
                    + " mkdir -p /odm/bin /odm/etc/selinux;"
                    + " cp \"" + suPath + "\" /odm/bin/su.tmp && mv /odm/bin/su.tmp /odm/bin/su"
                    + " && chmod 4755 /odm/bin/su || exit 1;"
                    + " chcon u:object_r:su_exec:s0 /odm/bin/su 2>/dev/null"
                    + " || chcon u:object_r:shell_data_file:s0 /odm/bin/su 2>/dev/null || true;"
                    + " printf '%s\\n'"
                    + " '(allow shell shell_data_file (file (execute execute_no_trans read open getattr)))'"
                    + " '(allow shell self (process (setuid setgid)))'"
                    + " '(typepermissive shell)' '(typepermissive adbd)'"
                    + " '(type su)' '(type su_exec)'"
                    + " '(roletype object_r su)' '(roletype object_r su_exec)'"
                    + " '(typeattribute su domain)' '(typepermissive su)'"
                    + " '(type_transition appdomain su_exec : process su)'"
                    + " '(allow appdomain su_exec (file (execute execute_no_trans read open getattr map)))'"
                    + " '(allow appdomain odm_file (dir (search)))'"
                    + " > /odm/etc/selinux/odm_sepolicy.cil;"
                    + " chcon u:object_r:sepolicy_file:s0 /odm/etc/selinux/odm_sepolicy.cil"
                    + " 2>/dev/null || true;"
                    + " rm -f /odm/etc/selinux/precompiled_sepolicy"
                    + " /odm/etc/selinux/precompiled_sepolicy.plat_and_mapping.sha256;"
                    + " sync; sync;"
                    + " echo 'PERSIST-INSTALLED — reboot, then: adb shell /odm/bin/su'",
            // 4) Verify what is on disk (content hash, not just presence).
            suPath == null || suSha.isEmpty() ? "echo 'verify skipped'"
                    : "sha=$(sha256sum /odm/bin/su 2>/dev/null | cut -d' ' -f1);"
                    + " [ \"$sha\" = \"" + suSha + "\" ]"
                    + " && echo VERIFY-OK || echo \"VERIFY-MISMATCH $sha\";"
                    + " ls -l /odm/bin/su /odm/etc/selinux/;"
                    + " cat /odm/etc/selinux/odm_sepolicy.cil 2>&1",
        };
    }

    static String[] stepLabels() {
        return new String[] {
            "flag: ADB on from every boot (idme fos_flags |= 0x1)",
            "backup: current /odm → " + BACKUP,
            "install: setuid su + ODM policy CIL (remount rw)",
            "verify: content hashes + file list",
        };
    }

    private static byte[] sha256File(File f) {
        try {
            FileInputStream in = new FileInputStream(f);
            try {
                return sha256(in, false);
            } finally {
                in.close();
            }
        } catch (Exception e) {
            return new byte[0];
        }
    }

    private static byte[] sha256(InputStream in, boolean close) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
            return md.digest();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        } finally {
            if (close) {
                in.close();
            }
        }
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            sb.append(String.format("%02x", x));
        }
        return sb.toString();
    }
}
