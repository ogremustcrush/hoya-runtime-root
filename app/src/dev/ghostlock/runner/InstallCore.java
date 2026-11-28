package dev.ghostlock.runner;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.content.res.AssetFileDescriptor;
import android.net.Uri;
import android.provider.Settings;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Installs an APK from any readable stream through the system's own package
 * installer, via the session API.
 *
 * Chosen over a root `pm install` for two measured reasons: the exploit's
 * root context cannot reach the package service at all ("Can't find
 * service: package", measured 2026-11-28), while the app's own context can;
 * and the session path lets this app install on behalf of apps that the
 * unknown-sources gate blocks from installing on their own — which is what
 * makes "downloaded it in the browser, now install it" work on this
 * firmware. The gate itself is then a one-time user grant to this app
 * (Settings → Apps → GhostLock Runner → Install unknown apps); after that
 * no per-downloader setting matters ever again.
 */
final class InstallCore {

    static final String ACTION_RESULT = "dev.ghostlock.runner.INSTALL_RESULT";
    static final String EXTRA_STATUS = "status";
    static final String EXTRA_MESSAGE = "message";

    private InstallCore() {
    }

    /** True when this app may run installs at all (user granted once). */
    static boolean canInstall(Context ctx) {
        return ctx.getPackageManager().canRequestPackageInstalls();
    }

    /** The settings screen that grants it, where the firmware has one. */
    static Intent unknownSourcesSettings(Context ctx) {
        return new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES)
                .setData(Uri.parse("package:" + ctx.getPackageName()));
    }

    /**
     * Streams uri into a fresh full-install session and commits it. The
     * result arrives as a broadcast of ACTION_RESULT with EXTRA_STATUS (a
     * PackageInstaller.STATUS_*) and EXTRA_MESSAGE; the caller registers a
     * receiver for it before calling. Returns the session id as text, for
     * logs.
     */
    static String install(Context ctx, Uri uri) throws IOException {
        InputStream in = ctx.getContentResolver().openInputStream(uri);
        if (in == null) {
            throw new IOException("cannot open " + uri);
        }
        try {
            PackageInstaller pi = ctx.getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams p = new PackageInstaller.SessionParams(
                    PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            long size = -1;
            try {
                AssetFileDescriptor fd =
                        ctx.getContentResolver().openAssetFileDescriptor(uri, "r");
                if (fd != null) {
                    size = fd.getDeclaredLength();
                    fd.close();
                }
            } catch (Exception ignored) {
            }
            if (size > 0) {
                p.setSize(size);
            }
            int id = pi.createSession(p);
            PackageInstaller.Session session = pi.openSession(id);
            OutputStream out = session.openWrite("base.apk", 0, size);
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            out.flush();
            session.fsync(out);
            out.close();
            PendingIntent pending = PendingIntent.getBroadcast(ctx, id,
                    new Intent(ACTION_RESULT)
                            .setPackage(ctx.getPackageName())
                            .putExtra(EXTRA_MESSAGE, String.valueOf(uri)),
                    PendingIntent.FLAG_IMMUTABLE);
            session.commit(pending.getIntentSender());
            return String.valueOf(id);
        } finally {
            in.close();
        }
    }
}
