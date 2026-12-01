package dev.ghostlock.runner;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import java.util.Map;

import java.util.ArrayDeque;

/** UI for the GhostLock runner. The exploit runs in ExploitService (foreground-service oom_score_adj). */
public final class MainActivity extends Activity {

    private static final int BG = 0xFF0F172A;
    private static final int PANEL = 0xFF1E293B;
    private static final int BORDER = 0xFF334155;
    private static final int TEXT = 0xFFE2E8F0;
    private static final int MUTED = 0xFF94A3B8;
    private static final int DIM = 0xFF64748B;
    private static final int OK = 0xFF4ADE80;
    private static final int WARN = 0xFFFBBF24;
    private static final int BAD = 0xFFF87171;
    private static final int FOCUS_FILL = 0xFF38BDF8;
    private static final int FOCUS_BORDER = 0xFFE2E8F0;

    private static final int MAX_LINES = 600;

    private final ArrayDeque<String> lines = new ArrayDeque<String>();
    private final Object refreshLock = new Object();
    private TextView status;
    private TextView banner;
    private TextView console;
    private ScrollView scroller;
    private LinearLayout grantsBox;
    private Switch netSwitch;
    private Switch bootRootSwitch;
    private EditText keyInput;
    private volatile boolean updatingToggles;
    private volatile long lastBootProbe;
    private Button getRootButton;
    private volatile boolean poller;
    private volatile boolean refreshing;
    private volatile long shownLogLen = -1;
    private volatile long lastRootProbe;
    private volatile boolean lastRootOk;
    /** True once the console holds the user's own output instead of the payload log. */
    private volatile boolean consoleOwned;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Keep the display awake while the user reads the console.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        Runner.wipeStaleStateIfNewBoot(this);
        setContentView(buildUi());
        append("payload: " + Payload.dir(this) + "/" + Payload.NAME);
        refreshStatusAsync();
        startPoller();
    }

    /** Give the remote a starting point once the view tree is attached. */
    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus && getRootButton != null && getCurrentFocus() == null) {
            getRootButton.requestFocus();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshStatusAsync();
        startPoller();
        if (ExploitService.netShellOn(this)) {
            // net_wanted.txt says the user wants the shell, but the
            // listener died with the previous process. Ask for it again
            // from onResume: onCreate runs while the app is still
            // backgrounded and startService is rejected there.
            try {
                startService(new Intent(this, ExploitService.class));
            } catch (IllegalStateException e) {
                append("network shell not restarted: " + e.getMessage());
            }
        }
    }

    @Override
    protected void onDestroy() {
        poller = false;
        super.onDestroy();
    }

    // ---------------------------------------------------------------- ui

    private View buildUi() {
        int pad = dp(28);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText(R.string.app_name);
        title.setTextSize(22);
        title.setTextColor(TEXT);
        title.setPadding(0, 0, 0, dp(8));

        status = new TextView(this);
        status.setTextSize(16);
        status.setTypeface(Typeface.DEFAULT_BOLD);
        status.setText("checking root");
        status.setTextColor(MUTED);
        status.setPadding(dp(16), dp(12), dp(16), dp(12));
        status.setBackground(box(PANEL, BORDER));

        banner = new TextView(this);
        banner.setTextSize(32);
        banner.setTypeface(Typeface.DEFAULT_BOLD);
        banner.setGravity(android.view.Gravity.CENTER);
        banner.setPadding(0, dp(28), 0, dp(28));
        banner.setVisibility(View.GONE);
        try {
            android.graphics.drawable.Drawable ghost =
                    getDrawable(R.drawable.ic_launcher_foreground);
            banner.setCompoundDrawablesWithIntrinsicBounds(null, ghost, null, null);
            banner.setCompoundDrawablePadding(dp(10));
        } catch (Throwable ignored) {
        }

        console = new TextView(this);
        console.setTextColor(MUTED);
        console.setTextSize(12);
        console.setTypeface(Typeface.MONOSPACE);
        console.setPadding(dp(4), dp(8), dp(4), dp(8));

        scroller = new ScrollView(this);
        scroller.setBackground(box(0xFF0B1120, BORDER));
        // A scrollable view is focusable and sits before the buttons in the
        // tree, so it grabs initial focus and swallows every D-pad press as
        // a scroll that goes nowhere. The buttons are the only focusables.
        scroller.setFocusable(false);
        scroller.addView(console);
        LinearLayout.LayoutParams scrollerParams =
                new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        scrollerParams.topMargin = dp(12);
        scrollerParams.bottomMargin = dp(12);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);

        getRootButton = button("Get root", new Runnable() {
            @Override
            public void run() {
                confirmRun();
            }
        });
        buttons.addView(getRootButton, weight());
        buttons.addView(button("Root shell", new Runnable() {
            @Override
            public void run() {
                shellPrompt();
            }
        }), weight());
        buttons.addView(button("Clear", new Runnable() {
            @Override
            public void run() {
                clearLog();
            }
        }), weight());

        // Options are switches; only one-shot actions keep buttons. Both
        // switches describe a STATE (persistent ADB-at-boot, net shell up or
        // down), which is what a switch means; the switch always reflects the
        // measured truth when root can answer, the local record otherwise.
        LinearLayout toggles = new LinearLayout(this);
        toggles.setOrientation(LinearLayout.HORIZONTAL);
        toggles.setGravity(android.view.Gravity.CENTER_VERTICAL);
        bootRootSwitch = new Switch(this);
        bootRootSwitch.setText("ADB at boot");
        styleToggle(bootRootSwitch);
        bootRootSwitch.setOnCheckedChangeListener(
                new android.widget.CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(android.widget.CompoundButton b, boolean on) {
                        if (updatingToggles) {
                            return;
                        }
                        if (on) {
                            persistNow();
                        } else {
                            clearBootRoot();
                        }
                    }
                });
        netSwitch = new Switch(this);
        netSwitch.setText("Network shell");
        styleToggle(netSwitch);
        netSwitch.setOnCheckedChangeListener(
                new android.widget.CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(android.widget.CompoundButton b, boolean on) {
                        if (!updatingToggles) {
                            toggleNetShell();
                        }
                    }
                });
        toggles.addView(bootRootSwitch, weight());
        toggles.addView(netSwitch, weight());

        // ADB host key: a plain text box. Without an installed key the only
        // host that ever authorizes after a power cycle is the build-time
        // one — and installing a key needs root, which adb is the way to.
        keyInput = new EditText(this);
        keyInput.setTextColor(TEXT);
        keyInput.setHintTextColor(DIM);
        keyInput.setTextSize(13);
        keyInput.setSingleLine(true);
        keyInput.setEllipsize(android.text.TextUtils.TruncateAt.END);
        keyInput.setHint("ADB host key: paste the connecting PC's adbkey.pub");
        keyInput.setText(Runner.adbPubKeyRaw(this));
        LinearLayout keyRow = new LinearLayout(this);
        keyRow.setOrientation(LinearLayout.HORIZONTAL);
        keyRow.setGravity(android.view.Gravity.CENTER_VERTICAL);
        Button saveKey = button("Save key", new Runnable() {
            @Override
            public void run() {
                saveAdbKey();
            }
        });
        keyRow.addView(keyInput, weight());
        keyRow.addView(saveKey, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));

        root.addView(title);
        root.addView(status);
        root.addView(banner);
        root.addView(scroller, scrollerParams);
        root.addView(toggles);
        root.addView(keyRow);

        // Root for other apps: every stored decision lives in the store
        // this app's su enforces, and editing it here IS the policy —
        // revoking takes effect on that app's very next root request.
        TextView grantsTitle = new TextView(this);
        grantsTitle.setText("ROOT FOR OTHER APPS");
        grantsTitle.setTextSize(13);
        grantsTitle.setTextColor(DIM);
        grantsTitle.setLetterSpacing(0.12f);
        grantsTitle.setPadding(dp(2), dp(14), 0, dp(2));
        grantsBox = new LinearLayout(this);
        grantsBox.setOrientation(LinearLayout.VERTICAL);
        root.addView(grantsTitle);
        root.addView(grantsBox);
        refreshGrants();

        root.addView(buttons);
        syncTogglesFromPrefs();
        return root;
    }

    /** Rebuilds the grants list from the store + live requests. Cheap:
     *  the store is a handful of prefs entries. Called on build, on
     *  resume, and after every change made here. */
    private void refreshGrants() {
        if (grantsBox == null) {
            return;
        }
        grantsBox.removeAllViews();
        java.util.SortedMap<String, String> stored =
                RootBrokerService.storedGrants(this);
        Map<String, String> pending = RootBrokerService.pendingRequests();
        if (stored.isEmpty() && pending.isEmpty()) {
            TextView none = new TextView(this);
            none.setTextSize(13);
            none.setTextColor(DIM);
            none.setText("No app has asked for root yet. Any app can bind "
                    + "dev.ghostlock.runner/.RootBrokerService; direct "
                    + "/odm/bin/su calls are allowed only for apps listed "
                    + "here as allowed.");
            grantsBox.addView(none);
            return;
        }
        android.content.pm.PackageManager pm = getPackageManager();
        for (Map.Entry<String, String> e : stored.entrySet()) {
            addGrantRow(pm, e.getKey(), e.getValue());
        }
        for (Map.Entry<String, String> e : pending.entrySet()) {
            if (!stored.containsKey(e.getKey())) {
                addGrantRow(pm, e.getKey(), "pending");
            }
        }
    }

    private void addGrantRow(android.content.pm.PackageManager pm,
                             final String pkg, String state) {
        String label = pkg;
        try {
            label = String.valueOf(pm.getApplicationLabel(
                    pm.getApplicationInfo(pkg, 0)));
        } catch (Exception ignored) {
        }
        LinearLayout rowText = new LinearLayout(this);
        rowText.setOrientation(LinearLayout.VERTICAL);
        TextView name = new TextView(this);
        name.setText(label + "  " + ("always".equals(state) ? "— allowed"
                : "deny".equals(state) ? "— blocked" : "— awaiting an answer"));
        name.setTextSize(15);
        name.setTextColor("always".equals(state) ? 0xFF34D399
                : "deny".equals(state) ? 0xFFF87171 : TEXT);
        TextView sub = new TextView(this);
        sub.setText(pkg);
        sub.setTextSize(11);
        sub.setTextColor(DIM);
        rowText.addView(name);
        rowText.addView(sub);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        if (!"always".equals(state)) {
            buttons.addView(smallButton("Allow", new Runnable() {
                @Override
                public void run() {
                    RootBrokerService.setGrant(MainActivity.this, pkg,
                            RootBrokerService.GRANT_ALWAYS);
                    refreshGrants();
                }
            }));
        }
        if (!"deny".equals(state)) {
            buttons.addView(smallButton("Block", new Runnable() {
                @Override
                public void run() {
                    RootBrokerService.setGrant(MainActivity.this, pkg,
                            RootBrokerService.GRANT_DENY);
                    refreshGrants();
                }
            }));
        }
        if (!"pending".equals(state)) {
            buttons.addView(smallButton("Forget", new Runnable() {
                @Override
                public void run() {
                    RootBrokerService.setGrant(MainActivity.this, pkg, null);
                    refreshGrants();
                }
            }));
        }

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(android.view.Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(6), 0, dp(6));
        row.addView(rowText, weight());
        row.addView(buttons, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        grantsBox.addView(row);
    }

    /** button() at menu scale: the grant rows need three to fit one line. */
    private Button smallButton(String label, Runnable action) {
        Button b = button(label, action);
        b.setTextSize(12);
        b.setPadding(dp(10), b.getPaddingTop() / 2, dp(10),
                b.getPaddingBottom() / 2);
        return b;
    }

    private void styleToggle(Switch sw) {
        sw.setTextSize(15);
        sw.setTextColor(TEXT);
        sw.setPadding(dp(6), dp(12), dp(6), dp(12));
    }

    // ------------------------------------------------- option state helpers

    private SharedPreferences prefs() {
        return getSharedPreferences(Runner.PREFS, MODE_PRIVATE);
    }

    private void setBootRootPref(boolean v) {
        prefs().edit().putBoolean("boot_root", v).apply();
    }

    /** Show the locally known option states without firing listeners. */
    private void syncTogglesFromPrefs() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        updatingToggles = true;
        bootRootSwitch.setChecked(prefs().getBoolean("boot_root", false));
        netSwitch.setChecked(RootServer.listening());
        updatingToggles = false;
    }

    /** Switch OFF: clear the idme ADB bit (needs a live root). The /odm su
     *  stays in place — it is inert while adbd does not listen, and removing
     *  it again would mean writing to /odm, which toggling off should not
     *  require. */
    private void clearBootRoot() {
        setStatus("turning ADB-at-boot off…", WARN);
        new Thread(new Runnable() {
            @Override
            public void run() {
                boolean ok = false;
                try {
                    {
                        ok = Runner.rootExec(MainActivity.this,
                                "v=$(/vendor/bin/idme print 2>/dev/null"
                                        + " | sed -n 's/^fos_flags:[ ]*//p'"
                                        + " | head -1 | tr -dc '0-9a-fA-F');"
                                        + " [ -n \"$v\" ] || v=0;"
                                        + " /vendor/bin/idme fos_flags $(( 0x$v & ~1 )) &&"
                                        + " { echo 'fos_flags now:';"
                                        + " /vendor/bin/idme print | grep fos_flags; }",
                                30_000).indexOf("fos_flags now:") >= 0;
                    }
                } catch (Exception ignored) {
                }
                final boolean done = ok;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed()) {
                            return;
                        }
                        if (done) {
                            setBootRootPref(false);
                            setStatus("ADB-at-boot off (the /odm su stays;"
                                    + " toggle back to re-arm)", WARN);
                        } else {
                            setStatus("could not clear the idme flag — needs a"
                                    + " live root (Get root first)", BAD);
                        }
                        syncTogglesFromPrefs();
                    }
                });
            }
        }, "ghost-bootroot").start();
    }

    /** When root answers, ask the device itself whether the ADB bit is set;
     *  the switch then shows the measured state, not a remembered guess. */
    private void probeBootRootAsync() {
        if (!Runner.rootMarkerExists(this)) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - lastBootProbe < 15_000) {
            return;
        }
        lastBootProbe = now;
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    String out = Runner.rootCmd(MainActivity.this,
                            "/vendor/bin/idme print 2>/dev/null | grep fos_flags",
                            8_000);
                    java.util.regex.Matcher m = java.util.regex.Pattern
                            .compile("fos_flags:[ ]*(0x)?([0-9a-fA-F]+)").matcher(out);
                    if (m.find()) {
                        final boolean on = (Long.parseLong(m.group(2), 16) & 1) == 1;
                        runOnUiThread(new Runnable() {
                            @Override
                            public void run() {
                                setBootRootPref(on);
                                updatingToggles = true;
                                bootRootSwitch.setChecked(on);
                                updatingToggles = false;
                            }
                        });
                    }
                } catch (Exception ignored) {
                }
            }
        }, "bootroot-probe").start();
    }

    /** Save button next to the key box: store, and install now when root
     *  answers; every later successful root run installs it too. */
    private void saveAdbKey() {
        Runner.setAdbPubKey(MainActivity.this, keyInput.getText().toString());
        boolean unset = Runner.adbPubKeyRaw(MainActivity.this).trim().isEmpty();
        if (!unset && Runner.rootMarkerExists(MainActivity.this)
                && Runner.channelAnswersAsRoot(MainActivity.this, 3_000)
                && Runner.installAdbPubKey(MainActivity.this)) {
            setStatus("adb key installed", OK);
        } else if (unset) {
            setStatus("no adb key set — paste one to install it", WARN);
        } else {
            setStatus("adb key saved (installs at next root)", WARN);
        }
    }

    private Button button(String label, final Runnable action) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(15);
        b.setAllCaps(false);
        b.setTextColor(buttonText());
        // A flat GradientDrawable is a single state, so focused looks exactly
        // like idle and the remote gives no feedback. Use a state list so
        // focus is visible from across the room. No focusableInTouchMode:
        // that flag makes the first tap only take focus instead of clicking.
        b.setBackground(buttonBackground());
        b.setPadding(0, dp(10), 0, dp(10));
        b.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                action.run();
            }
        });
        return b;
    }

    /** Fill and border per interaction state: pressed/focused, idle. */
    private android.graphics.drawable.StateListDrawable buttonBackground() {
        android.graphics.drawable.StateListDrawable d =
                new android.graphics.drawable.StateListDrawable();
        d.addState(new int[]{android.R.attr.state_pressed},
                box(FOCUS_FILL, FOCUS_BORDER, 2));
        d.addState(new int[]{android.R.attr.state_focused},
                box(FOCUS_FILL, FOCUS_BORDER, 2));
        d.addState(new int[]{}, box(PANEL, BORDER, 1));
        return d;
    }

    /** Light text on the dark button, dark text on the bright focused button. */
    private android.content.res.ColorStateList buttonText() {
        return new android.content.res.ColorStateList(
                new int[][]{
                        new int[]{android.R.attr.state_pressed},
                        new int[]{android.R.attr.state_focused},
                        new int[]{}},
                new int[]{BG, BG, TEXT});
    }

    private LinearLayout.LayoutParams weight() {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        p.rightMargin = dp(4);
        p.leftMargin = dp(4);
        return p;
    }

    private GradientDrawable box(int fill, int stroke) {
        return box(fill, stroke, 1);
    }

    private GradientDrawable box(int fill, int stroke, int strokeWidth) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(10));
        d.setStroke(strokeWidth, stroke);
        return d;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    // ------------------------------------------------------------- status

    private void showBanner(final String text, final int color) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                banner.setText(text);
                banner.setTextColor(color);
                banner.setVisibility(View.VISIBLE);
            }
        });
    }

    private void hideBanner() {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                banner.setVisibility(View.GONE);
            }
        });
    }

    private void setStatus(final String text, final int color) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                status.setText(text);
                status.setTextColor(color);
            }
        });
    }

    private void append(final String s) {
        writeLogFile(s);
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                appendNow(s);
            }
        });
    }

    private void appendNow(String s) {
        synchronized (lines) {
            lines.addLast(s);
            if (lines.size() > MAX_LINES) {
                lines.removeFirst();
            }
            StringBuilder sb = new StringBuilder();
            for (String l : lines) {
                sb.append(l).append('\n');
            }
            console.setText(sb);
        }
        scroller.fullScroll(View.FOCUS_DOWN);
    }

    private void clearLog() {
        consoleOwned = true;
        synchronized (lines) {
            lines.clear();
            console.setText("");
        }
        shownLogLen = Runner.runLogLength(this);
    }

    private void writeLogFile(String s) {
        try {
            java.io.FileOutputStream f = new java.io.FileOutputStream(
                    new java.io.File(Payload.dir(this), "runner_ui.log"), true);
            try {
                f.write((s + "\n").getBytes("UTF-8"));
            } finally {
                f.close();
            }
        } catch (Exception ignored) {
        }
    }

    // -------------------------------------------------------------- flow

    /** The mailbox check blocks; keep refreshStatus off the UI thread. */
    private void refreshStatusAsync() {
        synchronized (refreshLock) {
            if (refreshing) {
                return;
            }
            refreshing = true;
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    refreshStatus();
                } finally {
                    refreshing = false;
                }
            }
        }, "ghost-refresh").start();
    }

    private void refreshStatus() {
        String s = ExploitService.status(this);
        if (s.startsWith("running") && ExploitService.exploitActive()) {
            setStatus(s, WARN);
            hideBanner();
        } else {
            // A probe with no daemon costs the full timeout, so probe at
            // most every 10s. Never write the result back to the status
            // file: a single slow probe would wipe a real ROOTED record.
            long now = System.currentTimeMillis();
            if (lastRootProbe == 0 || now - lastRootProbe >= 10_000) {
                lastRootProbe = now;
                lastRootOk = Runner.channelAnswersAsRoot(this, 5_000);
            }
            if (lastRootOk) {
                int pid = Runner.rootDaemonPid(this);
                setStatus("ROOTED" + (pid > 0 ? " · pid " + pid : ""), OK);
                showBanner("ROOTED!", OK);
            } else if (Runner.rootMarkerExists(this)) {
                setStatus("root daemon not answering. Tap Get root", WARN);
                hideBanner();
            } else if (ExploitService.isFailure(s)) {
                setStatus(s, BAD);
                showBanner("exploit failed", WARN);
            } else {
                setStatus("not rooted. Tap Get root", BAD);
                hideBanner();
            }
        }
        updateUiState();
        // Mirror the payload log while a run is live, and once on open.
        // After that the console belongs to the user (shell output, Clear).
        if (!consoleOwned && (ExploitService.exploitActive() || shownLogLen < 0)) {
            long logLen = Runner.runLogLength(this);
            if (logLen > 0 && logLen != shownLogLen) {
                shownLogLen = logLen;
                showPayloadLog(Runner.runLogTail(this, 300));
            }
        }
    }

    /** Replace the console with the payload log tail. */
    private void showPayloadLog(final String tail) {
        if (tail.length() == 0) {
            return;
        }
        final String[] body = tail.split("\n");
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                synchronized (lines) {
                    lines.clear();
                    lines.add("payload: " + Payload.dir(MainActivity.this) + "/"
                            + Payload.NAME);
                    for (String l : body) {
                        if (l.length() > 0) {
                            lines.add("  " + l);
                        }
                    }
                    while (lines.size() > MAX_LINES) {
                        lines.removeFirst();
                    }
                    StringBuilder sb = new StringBuilder();
                    for (String l : lines) {
                        sb.append(l).append('\n');
                    }
                    console.setText(sb);
                }
                scroller.fullScroll(View.FOCUS_DOWN);
            }
        });
    }

    private void startPoller() {
        if (poller) {
            return;
        }
        poller = true;
        new Thread(new Runnable() {
            @Override
            public void run() {
                while (poller) {
                    try {
                        Thread.sleep(3000);
                    } catch (InterruptedException e) {
                        return;
                    }
                    if (isFinishing() || isDestroyed()) {
                        return;
                    }
                    refreshStatusAsync();
                }
            }
        }, "ghost-poll").start();
    }

    private void confirmRun() {
        if (ExploitService.exploitActive()) {
            setStatus("run already in progress", WARN);
            return;
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                final boolean rooted = Runner.channelAnswersAsRoot(
                        MainActivity.this, 3_000);
                final String s = ExploitService.status(MainActivity.this);
                final boolean failed = ExploitService.isFailure(s);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed()) {
                            return;
                        }
                        if (rooted) {
                            showRerunDialog();
                        } else if (failed) {
                            showFailedRetryDialog();
                        } else {
                            showStartDialog();
                        }
                    }
                });
            }
        }, "ghost-confirm").start();
    }

    private void showStartDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Run the exploit?")
                .setMessage("The app closes while it runs. A run takes 1 to 3 minutes. "
                        + "It plays a sound when it finishes and reopens. "
                        + "If it fails, reboot before trying again.")
                .setPositiveButton("Run", (d, w) -> startRunAndLeave())
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showRerunDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Re-run the exploit?")
                .setMessage("A root daemon already exists. Each run leaves parked kernel "
                        + "threads behind; repeated runs without a reboot can destabilise "
                        + "the device.\n\nReboot first if this device has run the exploit "
                        + "many times.")
                .setPositiveButton("Run anyway", (d, w) -> startRunAndLeave())
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showFailedRetryDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Last run failed")
                .setMessage("Reboot before retrying. Failed runs leave parked kernel "
                        + "threads, and stacking runs makes panics likelier.")
                .setPositiveButton("Run anyway", (d, w) -> startRunAndLeave())
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ------------------------------------------------------------ persist

    /** Offer to make ADB + root survive reboot (see docs/PERSIST.md). */
    private void persistNow() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final boolean rooted = Runner.channelAnswersAsRoot(
                        MainActivity.this, 4_000) || Runner.suRootAvailable();
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed()) {
                            return;
                        }
                        if (!rooted) {
                            append("Persist needs a live root: press \"Get root\""
                                    + " first. (This run roots the current boot;"
                                    + " the persist step is what survives the"
                                    + " next reboot.)");
                            setStatus("root required first", WARN);
                            return;
                        }
                        showPersistDialog();
                    }
                });
            }
        }, "persist-check").start();
    }

    private void showPersistDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Make root survive reboot?")
                .setMessage("This writes to the device itself:\n\n"
                        + "• idme fos_flags |= 0x1 — ADB on from every boot\n"
                        + "• /odm/bin/su — setuid root shell\n"
                        + "• /odm/etc/selinux CIL permitting the adb shell to run"
                        + " it, and removal of the precompiled policy pair so"
                        + " init compiles the CIL in\n\n"
                        + "The current /odm is copied to " + Persist.BACKUP
                        + " before anything changes. Reboot afterwards; then"
                        + " `adb shell /odm/bin/su` is root on every boot."
                        + " Rollback restores the backup (docs/PERSIST.md).")
                .setPositiveButton("Write it", (d, w) -> runPersist())
                .setNegativeButton("Cancel", (d, w) -> syncTogglesFromPrefs())
                .show();
    }

    private void runPersist() {
        setStatus("persisting…", WARN);
        new Thread(new Runnable() {
            @Override
            public void run() {
                String[] labels = Persist.stepLabels();
                String[] steps = Persist.steps(MainActivity.this);
                boolean ok = labels.length == steps.length && steps.length > 0;
                for (int i = 0; ok && i < steps.length; i++) {
                    append("\n== " + labels[i]);
                    try {
                        append(Runner.rootExec(MainActivity.this, steps[i],
                                115_000).trim());
                    } catch (Exception e) {
                        append("step failed: " + e);
                        ok = false;
                    }
                }
                final boolean done = ok;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed()) {
                            return;
                        }
                        setStatus(done
                                ? "persisted — reboot, then adb shell /odm/bin/su"
                                : "persist incomplete — see the log above",
                                done ? OK : WARN);
                        if (done) {
                            setBootRootPref(true);
                            updatingToggles = true;
                            bootRootSwitch.setChecked(true);
                            updatingToggles = false;
                        }
                    }
                });
            }
        }, "ghost-persist").start();
    }

    /** Hand the run to the foreground service and exit. */
    private void startRunAndLeave() {
        consoleOwned = false;
        shownLogLen = -1;
        Intent i = new Intent(this, ExploitService.class)
                .setAction(ExploitService.ACTION_RUN);
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            startForegroundService(i);
        } else {
            startService(i);
        }
        // A stopped-but-alive activity can still draw a frame as the display
        // dozes; RenderThread aborts with EGL_BAD_ALLOC on this device.
        finish();
    }

    // ----------------------------------------------------------- shells

    private void toggleNetShell() {
        final boolean was = RootServer.listening();
        Intent i = new Intent(this, ExploitService.class)
                .setAction(ExploitService.ACTION_NET);
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            startForegroundService(i);
        } else {
            startService(i);
        }
        // Wait for the service to apply the toggle, then say what happened.
        // The service's own listener lines only reach the foreground
        // notification, which this device cannot display.
        new Thread(new Runnable() {
            @Override
            public void run() {
                for (int n = 0; n < 24 && RootServer.listening() == was; n++) {
                    try {
                        Thread.sleep(250);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                updateUiState();
                if (RootServer.listening()) {
                    append("network shell listening on port " + RootServer.PORT);
                    for (String ip : RootServer.lanIps()) {
                        append("  connect: nc " + ip + " " + RootServer.PORT);
                    }
                    append("  WARNING: unauthenticated shell on your LAN");
                } else {
                    append(was ? "network shell off" : "network shell did not start");
                }
                refreshStatusAsync();
            }
        }, "ghost-net").start();
    }

    private void updateUiState() {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                syncTogglesFromPrefs();
            }
        });
        probeBootRootAsync();
    }

    private void shellPrompt() {
        final EditText input = new EditText(this);
        input.setTextColor(TEXT);
        input.setHintTextColor(DIM);
        input.setHint("id");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        input.setMinLines(3);
        input.setTypeface(Typeface.MONOSPACE);
        input.setBackground(box(PANEL, BORDER));
        input.setPadding(dp(12), dp(12), dp(12), dp(12));

        new AlertDialog.Builder(this)
                .setTitle("Run as root")
                .setView(input)
                .setPositiveButton("Run", (d, w) -> shell(input.getText().toString()))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void shell(final String script) {
        if (script.trim().length() == 0) {
            return;
        }
        consoleOwned = true;
        new Thread(new Runnable() {
            @Override
            public void run() {
                append("$ " + script.replace("\n", "\n  "));
                // Nothing answers the mailbox without a live daemon. Say so
                // instead of blocking the probe timeout and printing nothing.
                if (!Runner.channelAnswersAsRoot(MainActivity.this, 3_000)) {
                    append("  not rooted. Tap Get root first");
                    return;
                }
                try {
                    String out = Runner.rootCmd(MainActivity.this, script, 30_000);
                    if (out.trim().length() == 0) {
                        append("  (no response)");
                        return;
                    }
                    for (String l : out.split("\n")) {
                        append("  " + l);
                    }
                    if (out.indexOf("[rc=") < 0) {
                        append("  (timed out; the command may still be running)");
                    }
                } catch (Exception e) {
                    append("shell error: " + e);
                }
            }
        }, "ghost-shell").start();
    }
}
