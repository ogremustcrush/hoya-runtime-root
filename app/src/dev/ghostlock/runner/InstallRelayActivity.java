package dev.ghostlock.runner;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.net.Uri;
import android.os.Bundle;
import android.os.ResultReceiver;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * The installer surface. It appears in the system's chooser for any
 * application/vnd.android.package-archive the user opens — a browser
 * download, a file in the downloader app — and installs it through
 * InstallCore, because most of those apps are themselves blocked by the
 * unknown-sources gate and this app holds the grant (once, by the user).
 *
 * RootBrokerService also launches it for programmatic installs requested
 * by other apps; the ResultReceiver then rides along in the intent and is
 * answered from the installer's result broadcast.
 */
public final class InstallRelayActivity extends Activity {

    public static final String EXTRA_URI = "apk_uri";
    public static final String EXTRA_REPLY = "reply";
    public static final String EXTRA_CALLER = "caller";

    private ResultReceiver reply;
    private boolean started;
    private File staged;
    private TextView labelView;

    private final BroadcastReceiver result = new BroadcastReceiver() {
        @Override
        public void onReceive(Context ctx, Intent intent) {
            int status = intent.getIntExtra(InstallCore.EXTRA_STATUS, -1);
            String message = intent.getStringExtra(InstallCore.EXTRA_MESSAGE);
            boolean ok = status == PackageInstaller.STATUS_SUCCESS;
            say(ok ? "installed." : "install failed: " + message);
            if (reply != null) {
                Bundle b = new Bundle();
                b.putString(RootBrokerService.EXTRA_OUT,
                        (ok ? "install ok" : "install failed: " + message)
                                + " (" + intent.getStringExtra(InstallCore.EXTRA_MESSAGE) + ")");
                reply.send(ok ? RootBrokerService.RESULT_OK
                        : RootBrokerService.RESULT_FAILED, b);
            }
            new android.os.Handler().postDelayed(new Runnable() {
                @Override
                public void run() {
                    finish();
                }
            }, 4_000);
        }
    };

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        setTitle("Install APK");
        TextView view = new TextView(this);
        view.setTextSize(17f);
        view.setPadding(dp(24), dp(24), dp(24), dp(24));
        setContentView(view);
        labelView = view;

        reply = getIntent().<ResultReceiver>getParcelableExtra(EXTRA_REPLY);
        Uri uri = getIntent().getData();
        if (uri == null) {
            uri = getIntent().<Uri>getParcelableExtra(EXTRA_URI);
        }
        if (uri == null) {
            say("nothing to install");
            finish();
            return;
        }
        final Uri src = uri;
        final String caller = getIntent().getStringExtra(EXTRA_CALLER);
        registerReceiver(result, new IntentFilter(InstallCore.ACTION_RESULT));

        new Thread(new Runnable() {
            @Override
            public void run() {
                final String summary = describe(src);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing()) {
                            return;
                        }
                        confirm(src, summary, caller);
                    }
                });
            }
        }, "install-describe").start();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        try {
            unregisterReceiver(result);
        } catch (Exception ignored) {
        }
    }

    /** Copy to cache (so the archive can be inspected and re-fed), read its
     *  name and package, and return one human line about it. */
    private String describe(Uri uri) {
        try {
            staged = new File(getCacheDir(), "install.apk");
            InputStream in = getContentResolver().openInputStream(uri);
            if (in == null) {
                return "cannot open the file";
            }
            try {
                OutputStream out = new FileOutputStream(staged);
                try {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                    }
                } finally {
                    out.close();
                }
            } finally {
                in.close();
            }
            PackageInfo info = getPackageManager().getPackageArchiveInfo(
                    staged.getAbsolutePath(), 0);
            if (info == null) {
                return "not a readable APK";
            }
            ApplicationInfo ai = info.applicationInfo;
            ai.sourceDir = staged.getAbsolutePath();
            ai.publicSourceDir = staged.getAbsolutePath();
            String name = String.valueOf(getPackageManager().getApplicationLabel(ai));
            return name + "\n" + info.packageName + "  v" + info.versionName
                    + "\n" + (staged.length() / 1024) + " KiB";
        } catch (Exception e) {
            return "cannot read the file: " + e;
        }
    }

    private void confirm(Uri src, String summary, String caller) {
        if (summary.startsWith("cannot") || summary.startsWith("not a")) {
            // Leave the screen up: the reason (usually a missing storage
            // grant) is the thing the user needs to read.
            say(summary + "\n\nIf this is a file:// path on shared storage, the"
                    + " storage read grant is missing (one-time):\nadb shell pm grant "
                    + getPackageName() + " android.permission.READ_EXTERNAL_STORAGE");
            answerFailed(summary);
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Install this app?")
                .setMessage(summary + (caller == null ? ""
                        : "\n\nrequested by: " + caller))
                .setPositiveButton("Install", (d, w) -> beginInstall())
                .setNegativeButton("Cancel", (d, w) -> {
                    answerFailed("cancelled on the device");
                    finish();
                })
                .setOnCancelListener(d -> {
                    answerFailed("cancelled on the device");
                    finish();
                })
                .show();
    }

    private void beginInstall() {
        if (started) {
            return;
        }
        started = true;
        if (!InstallCore.canInstall(this)) {
            new AlertDialog.Builder(this)
                    .setTitle("Install unknown apps")
                    .setMessage("This is the one-time grant that makes the rest "
                            + "possible. This firmware has no toggle for it — the "
                            + "grant is one command from a rooted adb shell:\n\n"
                            + "  adb shell appops set " + getPackageName()
                            + " android:request_install_packages allow\n\n"
                            + "It persists across reboots and updates; it is only"
                            + " lost by uninstalling the app.")
                    .setPositiveButton("Open settings", (d, w) -> {
                        try {
                            startActivity(InstallCore.unknownSourcesSettings(this));
                        } catch (Exception e) {
                            say("this firmware has no such settings page — run the"
                                    + " appops command shown above from rooted adb");
                        }
                        started = false;
                    })
                    .setNegativeButton("Later", (d, w) -> {
                        answer(RootBrokerService.RESULT_NO_PERMISSION,
                                "install permission not granted");
                        finish();
                    })
                    .show();
            return;
        }
        say("installing…");
        try {
            InstallCore.install(this, Uri.fromFile(staged));
        } catch (Exception e) {
            say("install failed: " + e);
            answerFailed(String.valueOf(e));
            started = false;
        }
    }

    private void answerFailed(String why) {
        answer(RootBrokerService.RESULT_DENIED, why);
    }

    private void answer(int code, String why) {
        if (reply != null) {
            Bundle b = new Bundle();
            b.putString(RootBrokerService.EXTRA_OUT, why);
            reply.send(code, b);
        }
    }

    private void say(String s) {
        final String text = s;
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (labelView != null && !isFinishing()) {
                    labelView.setText(text);
                }
            }
        });
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
