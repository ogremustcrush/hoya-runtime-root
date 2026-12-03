# GhostLock Runner (app/)

Plain-Java Android app (`dev.ghostlock.runner`), targetSdk 28 so the
payload can `exec()` from the app data dir (Android 10+ blocks that for
apps targeting API 29 or newer).

## What it does

1. Ships `ghostpw` as an APK asset and extracts it to `files/ghostpw`
   when it is missing or its SHA-256 differs from the asset, then sets
   the exec bit. `app/build.sh` takes the payload from `GHOSTPW=` or from
   `exploit/build/ghostpw`. No binary patch is applied: the payload
   resolves its mailbox directory at runtime, and the app passes
   `GHOST_ROOTDIR=<files dir>` in the child environment, so
   `rootcmd`/`rootout`/`ROOTED`/`child.log` land in app data. The asset
   is stored compressed, so the check streams it rather than using
   `openFd`.
2. **Get root** hands the run to `ExploitService` (foreground service)
   and closes the activity. It first asks when a daemon already answers
   or the last run failed. A visible activity pins `oom_score_adj=0`,
   which breaks the exploit's tuned spray; the service waits for AMS to
   give it a non-zero adj (service class, ~200), writes
   `oom_score_adj=200` itself, then runs the payload with output
   appended to `files/ghost_run.log`.
3. The status view probes the mailbox with `id` at most every 10
   seconds; the network shell probes on its own. A `uid=0` answer flips
   the UI to ROOTED and shows the recorded pid. A `ROOTED` file with no
   answer shows "root daemon not answering"; `rootd.pid` alone is never
   treated as proof.
4. **Root shell** sends scripts through `rootcmd` and shows `rootout`.
   One script at a time, and one `[rc=N]` per script. Scripts over 4000
   bytes are rejected rather than truncated. The app renames a temp file
   into place and the daemon renames it away before reading, so neither
   side sees a half-written script. A command running past 120 seconds
   is killed and reported as rc 124. If a script times out on the app
   side, the next one waits up to 5 seconds for the previous `[rc=]` and
   otherwise fails, so a late result is never reported as the new
   command's output.
5. **Network shell** starts a TCP server (port 4444). It executes each
   line with `/system/bin/sh` as the app UID until `ghost_rootd` answers,
   then switches to the mailbox automatically; a connection that starts
   unrooted prints `[ghost_rootd appeared. Switching to uid 0]` and
   continues as root. It never downgrades: if the daemon dies mid-session
   the connection stops answering rather than re-running the line as the
   app uid. `nc <device-ip> 4444`. Unauthenticated. Anyone on the LAN can
   use it, so enable it deliberately. The choice is stored in
   `net_wanted.txt`; opening the activity restarts the service from
   `onResume` when that flag is set, because the listener dies with the
   process (`onCreate` runs while the app is still backgrounded, where
   `startService` is rejected). The Network-shell switch always reflects
   the measured state (socket bound, accept loop running), never a
   remembered value.
6. No boot receiver: auto-running a panicky exploit on every boot could
   boot-loop the device, so rooting is always manual (**Get root** or
   `am broadcast -a dev.ghostlock.runner.RUN -f 0x01000000`, which only
   adb shell and root can deliver because the receiver requires
   `android.permission.DUMP`). The `-f 0x01000000` flag
   (`FLAG_RECEIVER_INCLUDE_BACKGROUND`) is required: without it the
   system drops the broadcast as background execution and no run starts.
7. On completion the service beeps (chime on success, buzz on failure
   or timeout), writes the result to `exploit_status.txt`, and reopens
   the activity only if the display is interactive (dozing surfaces abort
   RenderThread with `EGL_BAD_ALLOC`). If nothing answers after 5
   minutes it reports that and leaves the payload parked rather than
   killing it, because killing a parked payload runs the futex teardown
   that panics.
8. State from a previous boot is wiped when `/proc/sys/kernel/random/boot_id`
   changes: `rootcmd`, `rootout`, `rootd.pid`, `ROOTED`,
   `exploit_status.txt`.
9. **Option switches** describe states, and are re-synced from
   measurement whenever measurement exists. **ADB at boot** reads the
   idme `fos_flags` bit through the root daemon (throttled) and shows
   the real bit when root answers, the local record otherwise;
   switching it on runs the persist sequence, switching it off clears
   the bit — the `/odm` files stay, inert while adbd does not listen,
   because removing them would mean writing to `/odm` again just to
   turn a flag off.
10. **ADB host key.** The text box stores one public-key line
   (`Runner.KEY_ADB_PUBKEY`). `Runner.installAdbPubKey` writes it
   through the root daemon — idempotent append of the exact line, then
   mode 0640 root:root, adbd's requirement. Every successful exploit
   run installs it; the Save button does the same immediately when
   root currently answers. Nothing is baked into the public APK: with
   no key pasted the app installs none. A private build may bake a
   default by setting `Runner.ADB_PUBKEY` at compile time.

`ghost_rootd` runs in the app's cgroup, so force-stopping the app or
reinstalling the APK kills it. The files stay (`rootd.pid` keeps the
dead pid), but nothing answers the mailbox and port 4444 refuses
connections. Clearing app data removes the files too. Root again after
any of those.

## Other apps: the root broker and the install relay

`RootBrokerService` (exported, action `dev.ghostlock.runner.ROOT`) takes
a one-script root request from any app: `cmd`, plus a `ResultReceiver`
under `reply`; the calling uid identifies the requester. First-time
requests are decided on the device by `RootPromptActivity` — Deny / Allow
once / Always allow; Always and Deny persist (Deny auto-refuses without
re-prompting), once applies to exactly one request, no answer within 90 s
is a deny. With no root running the broker answers RESULT_NO_ROOT and
never starts a run itself: a run is one-shot per boot and may panic the
kernel, so that call stays the user's.

**Enforcement.** Two layers, and they are different in kind. The
per-app decision store (`shared_prefs/root_grants.xml`, key `g_<package>`)
is enforced by `RootBrokerService` itself: a request from another app is
prompted (Deny / Allow once / Always allow) and answered or refused in
the broker. The root channels do not consult that store: both the daemon
socket and `/odm/bin/su` apply one coarser gate — a caller already at
real uid 0 is allowed, and every other caller, **including the adb
shell**, which is uid 2000 on this unit (measured `id`), is allowed only
if the root-owned file `/data/local/tmp/hoya-su-allow` lists a signing
certificate compiled into the binary (currently: this app's). That file
is therefore a delegation switch covering every not-yet-root path:
present with a listed certificate, root is on for the adb-shell path and
for app callers alike; removed, all of those close together — which is
recoverable in one plain command, because `/data/local/tmp` is writable
by the adb shell too, and rewriting the file needs no root. The two
channels are otherwise identical, and the kernel is
the third layer: app domains cannot reach `/odm/bin/su` at all (three
neverallow families close the exec transition — docs/PERSIST.md), so an
app's only root path is the daemon socket, and the only way to that
socket is normally the broker. The **Root for other apps** screen edits
the per-app store; it does not touch the switch file. A third-party app
that connects to `@hoya-root` directly is governed by the switch only —
skipping the broker skips the prompt, a deliberate, documented boundary
of a one-user lab device (a per-app native check would need
uid→package resolution in the daemon; it trusts only what the kernel
asserts).

`dev.ghostlock.runner.INSTALL` (same service) or simply opening a
downloaded `.apk` lands in `InstallRelayActivity`, which first shows what
the APK actually is (name, package, version, size — read from the staged
copy via `getPackageArchiveInfo`), confirms with the user, and installs
through `PackageInstaller` sessions (`InstallCore`). The relay exists
because browsers and downloaders here cannot install their own downloads:
this firmware has no unknown-sources UI at all, and the gate is the
per-app `android:request_install_packages` op, denied by default
(measured 2026-11-28: the legacy `install_non_market_apps` is already 1;
the per-app op is what refused). The grant is one rooted-adb command per
app and survives reboots and updates, lost on uninstall — and it must be
granted after the package exists (a grant applied to a not-yet-installed
package is silently dropped, measured 2026-11-28):

```bash
adb shell appops set dev.ghostlock.runner android:request_install_packages allow
```

Root deliberately does not do these installs: the exploit's root context
cannot reach the package service at all (`Can't find service: package`,
measured), while the app's own context does not need root for the
session API.

## Build (no Gradle)

```sh
./exploit/build.sh    # payload (or set GHOSTPW=...)
./app/build.sh        # aapt2 + javac + d8/r8 + apksigner
```

Then upload `app/hoya-runner.apk` to your own LAT app. As far as I know
LAT is the only route onto the device; the account and the LAT app have
to be yours, this project cannot ship one.

Requires `ANDROID_SDK_ROOT` (or the default `~/Library/Android/sdk`) with
build-tools 34.0.0 and platform android-30. The script probes the bundled
`d8` and falls back to a stock `r8.jar` (downloaded into
`$HOME/.hoya-runner`) if it crashes. Signing uses
`$HOME/.hoya-runner/runner.jks`, created on first run (`KS`/`KS_PASS`
override).

## Layout

- `Payload.java`: asset extraction, SHA-256 refresh, exec bit.
- `Runner.java`: spawns ghostpw (quiet, log-to-file, env from
  `EXPLOIT_ENV`), mailbox client, log tailing, boot-id state wipe.
- `ExploitService.java`: foreground service: adj wait, exploit run,
  status file, notification, result chime, net-shell toggle.
- `RootServer.java`: TCP shell (app context, upgrades to root mailbox).
- `MainActivity.java`: status view, log console, shell dialog, option
  switches, ADB key box; closes itself when a run starts.
- `RootBrokerService.java` / `RootPromptActivity.java`: root broker for
  other apps + the on-device grant dialog.
- `InstallCore.java` / `InstallRelayActivity.java`: session-API installs
  for APKs opened from other apps (the chooser entry).
- `RunReceiver.java`: adb/headless trigger
  (`am broadcast ... RUN -f 0x01000000`).

## Files in the app's private files dir

The app and the root daemon write these under the app's private files
dir. The package directory is 0700 and `files/` is 0771 on the device.
`rootout`, `rootd.pid`, and `ROOTED` are created by root; the rest by
the app. `rootcmd` is 0666 and becomes app-owned once the app renames
`rootcmd.tmp` over it; the daemon renames it to `rootcmd.run` before
reading and unlinks that, so `rootcmd` is often absent.

`ghostpw`, `ghostpw.tmp`, `ghost_run.log`, `child.log`, `ktrace.txt`,
`rootcmd`, `rootcmd.tmp`, `rootout`, `rootd.pid`, `ROOTED`,
`exploit_status.txt`, `net_wanted.txt`, `runner_ui.log`, `boot_id.txt`,
and, only on the alternate root paths, `root.sh`, `trigger`,
`trigger.err`, `ran`.
