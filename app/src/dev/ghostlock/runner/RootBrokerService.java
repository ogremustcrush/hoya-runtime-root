package dev.ghostlock.runner;

import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Binder;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.ResultReceiver;

import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The root broker: the Magisk/SuperSU-manager role for this device. Other
 * (normal, untrusted) apps ask here to run one command as root; the request
 * is decided by a prompt on the device and remembered per app, and the
 * command runs through the root daemon the exploit left behind.
 *
 * Contract for clients (no AIDL on purpose — a started service plus a
 * ResultReceiver crosses processes with the plain SDK):
 *
 *   Intent i = new Intent("dev.ghostlock.runner.ROOT")
 *           .setPackage("dev.ghostlock.runner")
 *           .putExtra("cmd", "id")                  // one shell script
 *           .putExtra("reply", new ResultReceiver(handler) { ... });
 *   context.startService(i);
 *
 * onReceiveResult gets one of the RESULT_* codes below; the "out" extra
 * carries the command's output when RESULT_OK, and the reason otherwise.
 *
 * Decisions are per calling package: "always" persists, "once" lives in
 * memory and applies to exactly one request. Without root currently running
 * (fresh boot, no exploit run) every request is refused with RESULT_NO_ROOT
 * — the broker never starts a run itself, because a run is one-shot per
 * boot and may panic the kernel: that call stays the user's, in the app.
 */
public final class RootBrokerService extends Service {

    public static final String ACTION_ROOT = "dev.ghostlock.runner.ROOT";
    /** Install relay: extras EXTRA_URI (content:// the requester can share)
     *  + EXTRA_REPLY; handled by InstallRelayActivity, which does the device
     *  confirmation and answers the receiver. The requesting app never needs
     *  the install permission itself — that gate lives here, once. */
    public static final String ACTION_INSTALL = "dev.ghostlock.runner.INSTALL";
    public static final String EXTRA_URI = "apk_uri";
    public static final String EXTRA_CALLER = "caller";
    public static final String EXTRA_CMD = "cmd";
    public static final String EXTRA_REPLY = "reply";
    public static final String EXTRA_OUT = "out";
    public static final String EXTRA_PKG = "pkg";

    public static final int RESULT_OK = 0;
    public static final int RESULT_DENIED = 1;
    public static final int RESULT_NO_ROOT = 2;
    public static final int RESULT_TOO_LONG = 3;
    public static final int RESULT_FAILED = 4;
    public static final int RESULT_BUSY = 5;
    public static final int RESULT_NO_PERMISSION = 6;

    /** Prompt decisions, passed back from RootPromptActivity. */
    static final int DECIDE_DENY = 0;
    static final int DECIDE_ONCE = 1;
    static final int DECIDE_ALWAYS = 2;

    static final String GRANTS = "root_grants";
    static final String GRANT_ALWAYS = "always";
    /** A decision the user can flip back in the app; auto-refuses without prompting. */
    static final String GRANT_DENY = "deny";

    private static final long PROMPT_TIMEOUT_MS = 90_000;
    private static final long CMD_TIMEOUT_MS = 15_000;

    private static final Map<String, Pending> PENDING = new ConcurrentHashMap<>();
    private static final Set<String> ALLOWED_ONCE =
            Collections.synchronizedSet(new HashSet<String>());
    private static Handler WORK;

    private static final class Pending {
        final ResultReceiver reply;
        final String pkg;
        final String label;
        final String cmd;
        final Runnable timeout;

        Pending(ResultReceiver reply, String pkg, String label, String cmd, Runnable timeout) {
            this.reply = reply;
            this.pkg = pkg;
            this.label = label;
            this.cmd = cmd;
            this.timeout = timeout;
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        HandlerThread t = new HandlerThread("ghost-broker");
        t.start();
        WORK = new Handler(t.getLooper());
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null) {
            return START_NOT_STICKY;
        }
        final ResultReceiver reply = intent.<ResultReceiver>getParcelableExtra(EXTRA_REPLY);
        // The startService binder call is still in flight here, so the
        // calling uid is the requesting app, not the daemon or shell.
        final int uid = Binder.getCallingUid();
        if (ACTION_INSTALL.equals(intent.getAction())) {
            handleInstall(intent.<android.net.Uri>getParcelableExtra(EXTRA_URI), reply, uid);
            return START_NOT_STICKY;
        }
        final String cmd = intent.getStringExtra(EXTRA_CMD);
        if (cmd == null || reply == null) {
            return START_NOT_STICKY;
        }
        WORK.post(new Runnable() {
            @Override
            public void run() {
                handle(RootBrokerService.this, cmd, reply, uid);
            }
        });
        return START_NOT_STICKY;
    }

    /** Hand a shared APK to the on-device installer activity, which confirms
     *  it with the user and answers the receiver. No root is involved on
     *  purpose: the exploit's root context cannot reach the package service
     *  (measured), while the app's own context installs fine with the
     *  one-time REQUEST_INSTALL_PACKAGES grant. */
    private void handleInstall(android.net.Uri uri, ResultReceiver reply, int uid) {
        if (uri == null) {
            if (reply != null) {
                Bundle out = new Bundle();
                out.putString(EXTRA_OUT, "no apk uri given (extra " + EXTRA_URI + ")");
                reply.send(RESULT_TOO_LONG, out);
            }
            return;
        }
        String caller = null;
        String[] pkgs = getPackageManager().getPackagesForUid(uid);
        if (pkgs != null && pkgs.length > 0) {
            caller = pkgs[0];
            try {
                caller = String.valueOf(getPackageManager().getApplicationLabel(
                        getPackageManager().getApplicationInfo(caller, 0)));
            } catch (Exception ignored) {
            }
        }
        startActivity(new Intent(this, InstallRelayActivity.class)
                .putExtra(InstallRelayActivity.EXTRA_URI, uri)
                .putExtra(InstallRelayActivity.EXTRA_REPLY, reply)
                .putExtra(EXTRA_CALLER, caller)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }

    /** Called on the worker: identify the caller, consult grants, maybe prompt. */
    private static void handle(Context ctx, String cmd, ResultReceiver reply, int uid) {
        Bundle out = new Bundle();
        if (cmd.getBytes(java.nio.charset.Charset.forName("UTF-8")).length
                > Runner.MAX_CMD_BYTES) {
            out.putString(EXTRA_OUT, "command too long (max " + Runner.MAX_CMD_BYTES + ")");
            reply.send(RESULT_TOO_LONG, out);
            return;
        }
        PackageManager pm = ctx.getPackageManager();
        String[] pkgs = pm.getPackagesForUid(uid);
        if (pkgs == null || pkgs.length == 0) {
            out.putString(EXTRA_OUT, "cannot identify the requesting package");
            reply.send(RESULT_DENIED, out);
            return;
        }
        final String pkg = pkgs[0];
        String label = pkg;
        try {
            ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            label = String.valueOf(pm.getApplicationLabel(ai));
        } catch (Exception ignored) {
        }

        SharedPreferences grants = ctx.getSharedPreferences(GRANTS, Context.MODE_PRIVATE);
        if (GRANT_ALWAYS.equals(grants.getString("g_" + pkg, null))) {
            runScript(ctx, pkg, cmd, reply);
            return;
        }
        if (ALLOWED_ONCE.remove(pkg)) {
            runScript(ctx, pkg, cmd, reply);
            return;
        }
        if (GRANT_DENY.equals(grants.getString("g_" + pkg, null))) {
            out.putString(EXTRA_OUT, "blocked: this app is denied in GhostLock"
                    + " Runner (Root for other apps) — change it there");
            reply.send(RESULT_DENIED, out);
            return;
        }
        if (PENDING.containsKey(pkg)) {
            out.putString(EXTRA_OUT, "a request from this app is already awaiting approval");
            reply.send(RESULT_BUSY, out);
            return;
        }

        Runnable timeout = new Runnable() {
            @Override
            public void run() {
                Pending gone = PENDING.remove(pkg);
                if (gone != null) {
                    Bundle b = new Bundle();
                    b.putString(EXTRA_OUT, "no answer on the device within 90s");
                    gone.reply.send(RESULT_DENIED, b);
                }
            }
        };
        PENDING.put(pkg, new Pending(reply, pkg, label, cmd, timeout));
        WORK.postDelayed(timeout, PROMPT_TIMEOUT_MS);

        Intent prompt = new Intent(ctx, RootPromptActivity.class)
                .putExtra(EXTRA_PKG, pkg)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        ctx.startActivity(prompt);
    }

    /** Persisted per-package decisions ("always"/"deny"), keyed by package.
     *  This is the store the /odm su enforces — editing it IS the policy. */
    static java.util.SortedMap<String, String> storedGrants(Context ctx) {
        java.util.TreeMap<String, String> out = new java.util.TreeMap<>();
        for (Map.Entry<String, ?> e : ctx.getSharedPreferences(GRANTS,
                Context.MODE_PRIVATE).getAll().entrySet()) {
            if (e.getKey().startsWith("g_") && e.getValue() instanceof String) {
                out.put(e.getKey().substring(2), (String) e.getValue());
            }
        }
        return out;
    }

    /** One write, synchronous: the UI flips a decision and su sees it on
     *  the app's very next exec. null value removes the entry (re-prompts). */
    static void setGrant(Context ctx, String pkg, String value) {
        SharedPreferences.Editor ed = ctx.getSharedPreferences(GRANTS,
                Context.MODE_PRIVATE).edit();
        if (value == null) {
            ed.remove("g_" + pkg);
        } else {
            ed.putString("g_" + pkg, value);
        }
        ed.commit();
    }

    /** Requests awaiting an on-device answer right now: package -> label. */
    static Map<String, String> pendingRequests() {
        Map<String, String> out = new java.util.LinkedHashMap<>();
        for (Map.Entry<String, Pending> e : PENDING.entrySet()) {
            out.put(e.getKey(), e.getValue().label);
        }
        return out;
    }

    /** RootPromptActivity's buttons land here (any thread). */
    static void decide(Context ctx, String pkg, int decision) {
        final Pending p = PENDING.remove(pkg);
        if (p == null) {
            return; // already timed out
        }
        WORK.removeCallbacks(p.timeout);
        if (decision == DECIDE_DENY) {
            setGrant(ctx, pkg, GRANT_DENY);
            Bundle b = new Bundle();
            b.putString(EXTRA_OUT, "denied on the device (remembered; change"
                    + " it in GhostLock Runner)");
            p.reply.send(RESULT_DENIED, b);
            return;
        }
        if (decision == DECIDE_ONCE) {
            ALLOWED_ONCE.add(pkg);
        } else {
            setGrant(ctx, pkg, GRANT_ALWAYS);
        }
        WORK.post(new Runnable() {
            @Override
            public void run() {
                runScript(ctx.getApplicationContext(), pkg, p.cmd, p.reply);
            }
        });
    }

    /** Run one script through ghost_rootd and reply with its output. */
    private static void runScript(Context ctx, String pkg, String cmd, ResultReceiver reply) {
        Bundle out = new Bundle();
        out.putString(EXTRA_PKG, pkg);
        try {
            // rootd first (it also carries the network shell); the
            // persistent-root su second — usable as soon as the ODM policy
            // grants app domains, with no boot-time exploit run.
            String result = Runner.rootExec(ctx, cmd, CMD_TIMEOUT_MS);
            out.putString(EXTRA_OUT, result);
            reply.send(RESULT_OK, out);
        } catch (Exception e) {
            out.putString(EXTRA_OUT, "no root available: press Get root in GhostLock "
                    + "Runner (or make /odm/bin/su usable by apps); error: " + e);
            reply.send(RESULT_NO_ROOT, out);
        }
    }
}
