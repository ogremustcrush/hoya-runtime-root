package dev.ghostlock.runner;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;

/**
 * The device-side approval for a root request from another app
 * (the SuperUser-dialog role). The request timed out means denied: a
 * device dozing with nobody watching grants nothing to anyone.
 */
public final class RootPromptActivity extends Activity {

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        final String pkg = getIntent().getStringExtra(RootBrokerService.EXTRA_PKG);
        if (pkg == null) {
            finish();
            return;
        }
        String label = pkg;
        try {
            ApplicationInfo ai = getPackageManager().getApplicationInfo(pkg, 0);
            label = String.valueOf(getPackageManager().getApplicationLabel(ai));
        } catch (Exception ignored) {
        }
        new AlertDialog.Builder(this)
                .setTitle("Root access request")
                .setMessage(label + " is asking to run one command as root.\n\n"
                        + "Allow once runs this command only. Always allow"
                        + " remembers this app (clear grants by reinstalling"
                        + " this app, or with pm clear).")
                .setPositiveButton("Always allow", (d, w) ->
                        RootBrokerService.decide(this, pkg, RootBrokerService.DECIDE_ALWAYS))
                .setNeutralButton("Allow once", (d, w) ->
                        RootBrokerService.decide(this, pkg, RootBrokerService.DECIDE_ONCE))
                .setNegativeButton("Deny", (d, w) ->
                        RootBrokerService.decide(this, pkg, RootBrokerService.DECIDE_DENY))
                .setOnCancelListener(d ->
                        RootBrokerService.decide(this, pkg, RootBrokerService.DECIDE_DENY))
                .setOnDismissListener(d -> finish())
                .show();
    }
}
