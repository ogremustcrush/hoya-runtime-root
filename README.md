# hoya-runtime-root

GhostLock kernel exploit (CVE-2026-43499, futex PI-requeue
use-after-free) for the **Amazon Echo Show 15 (`hoya_ftv`)**, plus a
self-contained Android app that runs it on the device.

> ## Developer preview
>
> This is unfinished research code, not a product. It is **not** ready
> for general use.
>
> - **Undocumented and difficult.** There is no installer and no
>   troubleshooting guide. Expect to read the source and the logs to get
>   anywhere. Parts of the app are still rough.
> - **Dangerous.** A run can panic the kernel and reboot the device at
>   any moment, including during an update or while something is
>   writing. Do not run it on a device you depend on. Do not run it on a
>   device you do not own. Authorized use only, see [NOTICE](NOTICE).
> - **Support.** Issues and pull requests are welcome. A patch that
>   fixes the problem tends to land faster than a report that describes
>   it, so send the change if you can, but an issue is a fine way to
>   start.
> - **Unverified beyond one device.** It has been run on one Echo Show
>   15. A matching build fingerprint is not a promise that it works on
>   yours.
>
> Read [Limitations](#limitations) before you try anything.

**No warranty, held to you in plain words.** As far as the law allows,
this project comes with none — and since a license states that in small
print, here it is in large: if this code bricks your unit, gets you sued
by Amazon, runs over your wife, steals your dog, or barfs on your
homework, the authors are not responsible. (`LICENSE` says the same
thing more legally and less completely.) You are running a kernel
exploit against locked-down retail firmware, on purpose, on hardware you
agreed to own.

There are two roots here, and it helps to keep them straight. The
**runtime root** is what the exploit itself gives: it patches a running
process's credentials and sets SELinux permissive, so a reboot clears
it. That transience is the safety property — a reboot always restores a
stock device, bootloader and `dm-verity` untouched.

**Persistent root is the intended steady state**, and it is a one-time
step: on any one rooted boot, the app's **Persist root** action writes a
setuid `su` and an ODM SELinux policy into `/odm` (optionally an ADB-at-boot
flag too) — after that, every boot has root with no exploit run at all
(`adb shell /odm/bin/su`, and anything the ODM policy grants). A full
persistent image adds the piece that makes root usable **by apps**: the
root daemon (`hoya-sud`), an init-launched service under that same policy
which serves root over a private Unix socket — it exists because this
build's kernel policy categorically forbids the app→`su` exec transition,
for any app, signed by anyone. The Runner app prefers that socket, falls
back to `su`, and falls back again to the runtime root: one question,
whichever answer is present. A fresh install therefore roots once; a
persisted device never needs to run the exploit again. Those writes are
boot-critical, which is why they sit behind one explicit switch rather than
happening automatically — the app asks before writing, once, ever.
Rollback is a raw image restore — see [docs/PERSIST.md](docs/PERSIST.md),
whose sibling [docs/BURN-RECOVERY.md](docs/BURN-RECOVERY.md) covers the
other failure a boot-critical write can cause: recovering a unit that no
longer boots, through the SoC's burn mode. What is and is not true about
this device's bootloader, measured on one unit, is written up in
[docs/UNLOCK.md](docs/UNLOCK.md).

The main screen keeps one option where an option belongs: an **ADB
host key** text box — paste any host's `~/.android/adbkey.pub`, and
every successful root run keeps it installed in
`/data/misc/adb/adb_keys`, so that host authorizes over adb from then
on — including after a power cycle, when the app is the only thing left
that can reach root. (This is the write that ends the `adb:
unauthorized` dead-end: installing a key needs root, and root via adb
needs a key.)

## First install: the network-pi store round

Before there is root, there is only the store. Fire OS will not install
anything that did not come through Amazon's store client over signed
TLS — no sideload, and no adb yet. The **network-pi** round is the way
onto a virgin device, and it is how this app itself gets installed.

A Raspberry Pi becomes the Wi-Fi access point the device joins. Its DNS
responder points the store's own service hosts at the Pi; a TLS server
here answers them with a locally-minted certificate chain the store
client trusts, answers the store's JSON calls from prepared files, and
serves **whichever APK is staged in `files/candidate.apk`** in place of
one chosen catalog app. The device installs through its own store UI,
remote only, and the bytes arrive byte-exact — verified by hashing the
reinstalled APK. The round also refuses the update domains, forces every
DNS query through its resolver, and passively captures the session.

Two hard caveats, both learned the expensive way:

- **Tested on one firmware build.** The certificate chain, the store
  JSON shapes, the download host — all of it was proven on a single
  Echo Show 15 at build `hoya_PS75741.7082N`. Other builds may differ
  in any of it; treat this as one-unit truth, not device-family truth.
- **Run it immediately after a factory reset.** A device that has sat
  on an ordinary network downloads a certificate-revocation list that
  revokes the chain this round stands on; once it has it, the store
  rejects our server and installs stop landing. Freshly reset, the round
  works. After the CRL arrives, the only undo is another factory reset —
  which erases the device, so a unit that already has root should not
  use this round at all: install over adb, from F-Droid, or through the
  app's own installer instead.

Usage — full documentation in [network-pi/README.md](network-pi/README.md):

```sh
# clean Debian on the Pi: copy network-pi/ to /opt, then
sudo /opt/network-pi/setup.sh                    # AP + services, one time
cp myapp.apk /opt/network-pi/files/candidate.apk # APK to serve (identity auto-computed)
sudo /opt/network-pi/round.sh start              # AP up, round serving, capture on
     /opt/network-pi/round.sh status             # what is pointed / blocked / served
sudo /opt/network-pi/undo.sh                     # exact inverse: full Pi restore
```

On the device: factory-reset it, join the Pi's SSID from Settings →
Wi-Fi, open the Appstore, find the catalog app whose slot you are
using, press Install — your APK is what installs. One rule from the
store itself: its **update** path silently rejects a package that does
not match its catalog entry, so to ship a new build over an old one,
**uninstall the old first** (measured; see [docs/APP.md](docs/APP.md)).

## Other apps: root and installs

The app also plays the two roles a rooted phone gets from SuperSU or
Magisk's manager, sized to this one device:

- **Root requests.** Other (untrusted) apps ask `dev.ghostlock.runner` to
  run one command as root through `RootBrokerService`; the decision is a
  prompt on the device — Deny / Allow once / Always allow — remembered
  per app and enforced by the broker. The root channels apply one coarser
  gate, identical on socket and `su`: a caller already at real uid 0 is
  allowed; everyone else — including the adb shell, uid 2000 here — only
  while a root-owned file lists a signing certificate built into the
  binary (this app's). Per-app decisions live in the broker, which is normally an
  app's only route to root — the kernel closes app exec transitions, and
  the socket's practical gatekeeper is this app; an app that connects to
  the socket directly skips the prompt, a documented boundary
  (docs/APP.md, *Enforcement*). The app's **Root for other apps** screen
  lists every stored decision and lets you allow, block, or forget per
  app; deleting the certificate file closes every root path that is not
  already root — instantly recoverable, because a plain adb shell can
  rewrite that file. While root runs:

  ```java
  Intent i = new Intent("dev.ghostlock.runner.ROOT")
          .setPackage("dev.ghostlock.runner")
          .putExtra("cmd", "id")
          .putExtra("reply", new ResultReceiver(myHandler) { /* code, "out" */ });
  context.startService(i);
  ```

- **Installs.** A browser or downloader that is blocked by the
  unknown-sources gate hands its finished APK to **Install via
  GhostLock Runner** — the app appears in the system chooser for
  `.apk` files and installs through the platform's own session API
  (`RootBrokerService` action `INSTALL` does the same programmatically).
  This firmware has **no "Install unknown apps" toggle** — grant it once
  from a rooted adb shell, after the app is installed (an appops grant
  for a package that does not exist yet is silently dropped), and it
  persists across reboots and updates:

  ```bash
  adb shell appops set dev.ghostlock.runner android:request_install_packages allow
  ```

  Root deliberately does not do these installs: the exploit's root
  context cannot reach the package service at all (`Can't find service:
  package`, measured 2026-11-28), while the app's own context can.

## Contents

| Path | What |
|---|---|
| `exploit/src/` | Exploit sources for target `hoya-PS75741.7082N` |
| `exploit/build.sh` | Cross-compile `ghostpw` with `zig cc` (aarch64-linux-musl) → `exploit/build/ghostpw` |
| `app/` | "GhostLock Runner" APK, plain Java, no Gradle |
| `persist/` | The two root channels from one source (`su_persist.c`): the setuid `su` and the init-launched root daemon `hoya-sud` (abstract socket, same gate); `build.sh` builds both, `hoya-sud.rc` is the init service |
| `docs/DEVICE.md` | Device facts, exploit recipe, tuning knobs, root mailbox |
| `docs/APP.md` | App architecture, build and file layout |
| `docs/PERSIST.md` | Persistent root: what the action writes, why it works, rollback |
| `docs/UNLOCK.md` | Measured state of every below-Android write path |
| `network-pi/` | Raspberry Pi access-point package for the store-install round that sideloads the APK |
| `tools/measure.sh` | Measures the exploit's success rate over N clean-boot runs |
| `app/store/` | Store icons for LAT: `tablet_large_icon.png` (512x512, transparent), `fire_tv_icon.png` (1280x720, opaque), and their SVG sources |
| `CREDITS.md` | Upstream provenance (NebuSec/CyberMeowfia IonStack, Apache-2.0; KernelSnitch, MIT) |

## Build

No binaries are committed.

```sh
./exploit/build.sh     # payload  -> exploit/build/ghostpw
./app/build.sh         # payload + APK -> app/hoya-runner.apk
```

- `exploit/build.sh` needs `zig` (`brew install zig`).
- `app/build.sh` also stages the persistent-root payload: it uses
  `persist/build/su` (building it with `persist/build.sh` when `zig` is
  available, or whatever `PERSIST_SU=/path/to/su` names) as the APK
  asset `su`. Without it the APK still builds; "Persist root" then
  reports the payload missing.
- `app/build.sh` needs a JDK plus Android build-tools 34 and platform
  android-30 (`ANDROID_SDK_ROOT` / `ANDROID_HOME`, or the default
  `~/Library/Android/sdk`). It takes the payload from `GHOSTPW=/path/to/ghostpw`
  when set, otherwise from `exploit/build/ghostpw` (so run
  `exploit/build.sh` first).
- On the first run `app/build.sh` creates a local signing key at
  `$HOME/.hoya-runner/runner.jks` (`KS`, `KS_PASS` override it; the
  default password is `android`, fine only for a local sideload key).
  If build-tools' bundled `d8` is broken, it downloads a stock `r8.jar`
  into `$HOME/.hoya-runner`.
- `VERSION_CODE` / `VERSION_NAME` override the APK version (default
  `12` / `0.12`, matching the build that ships). Bump `VERSION_CODE`
  for each new build.

## Install

Two steps: get the APK, then get it onto the device.

**1. Get the APK.** Download `hoya-runner.apk` from
[Releases](../../releases), or build it yourself with the steps above.
Release builds are signed with the project's local key, so they can be
upgraded in place only by another build from here.

**2. Get it onto the device.** As far as I know, the only way to get an
APK onto the device is **LAT** (Amazon Live App Testing). You need your
own Amazon developer account and your own LAT app; this project cannot
ship one for you. Upload the APK to your LAT app, then install it on the
device through the Appstore.

## Limitations

Read these before running anything.

- **Root is per-boot — until you persist it.** A reboot clears a run's
  root, and the exploit itself can only ever patch the running kernel.
  The **Persist root** action is the separate approach: it writes a
  setuid `su` and a permissive shell domain into `/odm`, and root then
  survives every reboot ([docs/PERSIST.md](docs/PERSIST.md)). The
  bootloader is a different question: every below-Android write path on
  this device is gated by code inside the signed bootloader, measured in
  [docs/UNLOCK.md](docs/UNLOCK.md).
- **Force-stopping the app kills root.** `ghost_rootd` reparents to
  init but stays in the app's cgroup, so force-stop or a normal kill
  takes the daemon with it. Root is then gone until you run the exploit
  again.
- **A failed run needs a reboot.** Failed runs leave parked kernel
  threads; stacking runs without a reboot makes panics likelier. The app
  says so when it fails.
- **A panic loses whatever was in flight.** Not just the run: anything
  unsaved on the device at that moment.
- **The network shell is an unauthenticated root listener.** When root
  is up, port 4444 hands out a uid 0 shell to anyone who can reach the
  device on the LAN. It is wildcard-bound on purpose. Enable it only on
  a network you trust, and turn it off when you are done.
- **The exploit is probabilistic.** Measured at about 7 in 10 runs on
  one device, with a run taking 1 to 4 minutes. A failure needs a reboot
  before retrying, and your own device may land well above or below that
  figure. See [Success rate](#success-rate).
- **Uninstalling resets only the runtime root.** Runtime root lives in
  memory, so a reboot is the reset and there is nothing to clean up. The
  persistent install is not removed by uninstalling or rebooting; undo it
  by restoring the ODM backup the action takes first
  ([docs/PERSIST.md](docs/PERSIST.md) — Rollback).

## Using the app

1. Open **GhostLock Runner**.
2. Tap **Get root**.
3. The activity closes on purpose: a visible activity pins
   `oom_score_adj=0`, which breaks the exploit's spray. `ExploitService`
   (a foreground service) runs the payload instead, at the adj class the
   grooming counts are tuned for.
4. Wait. A run takes 1 to 3 minutes and succeeds about 8 times in 10.
   The device may beep when it finishes, and the app reopens itself if
   the screen is on. If nothing answers after 5 minutes the app reports
   that and leaves the payload running; check the log before rebooting.
5. If it fails, **reboot before retrying**. Failed runs leave parked
   kernel threads; stacking runs without a reboot makes panics likelier.
6. On success the app shows **ROOTED**. **Root shell** and **Network
   shell** are always available; the network shell also works without
   root (`nc <device-ip> 4444`; unauthenticated, so enable it
   deliberately).
7. To keep root across reboots: with root up, tap **Persist root**,
   confirm, and reboot when it reports `PERSIST-INSTALLED`. It backs up
   `/odm` first, is safe to re-run after a partial failure, and verifies
   what it wrote. After the reboot, `adb connect <device-ip>:5555` and
   `adb shell /odm/bin/su` is a root shell on every boot — no exploit
   run needed. See [docs/PERSIST.md](docs/PERSIST.md).

Headless trigger over adb:

```sh
adb shell am broadcast -a dev.ghostlock.runner.RUN -f 0x01000000
```

The `-f 0x01000000` flag (`FLAG_RECEIVER_INCLUDE_BACKGROUND`) is
required. Without it the system drops the broadcast with "Background
execution not allowed" and nothing runs. Only adb shell and root can
deliver it.

With the persistent image installed, the same receiver can also run a
read-only root check — no UI, no exploit, works over a plain adb shell:

```sh
adb shell am broadcast -n dev.ghostlock.runner/.RunReceiver \
    -a dev.ghostlock.runner.RUN --ez probe true -f 0x01000000
adb logcat -d -s GhostSvc | grep root-probe   # uid=0 ... context=u:r:hoya_su:s0
```

The result is the `root-probe:` log line naming which channel answered
(the root daemon, `/odm/bin/su`, or the running exploit's root); it asks
the same `rootExec` path the app itself uses, so it proves what an app
would actually get.

## Success rate

Measured on one Echo Show 15, 34 clean-boot runs, one run per boot:

| Runs | Rooted | Rate | 95% confidence interval |
|---|---|---|---|
| 34 | 24 | 70.6% | 54% to 83% |

Successes landed across the full range of attempts:

| Attempt that landed | Runs |
|---|---|
| 1 | 4 |
| 2 | 2 |
| 3 | 2 |
| 4 | 1 |
| 5 | 1 |
| 6 | 2 |
| 7 | 1 |
| 8 | 5 |
| 9 | 3 |
| 10 | 1 |
| 11 | 2 |
| none (12 misses) | 10 |

All ten failures used all 12 attempts and ended at `cfi miss attempt=12
step=4`, meaning the deposit never landed in the target slot; the CFI
verification caught it and the run reported `failed. Reboot before
retrying`. None of the 34 runs panicked.

Fitting the per-attempt probability with the failures treated as
censored gives about 9% per attempt, and the attempts behave like
independent tries, so the 12-attempt cap is what limits the rate.
Raising the cap would help only slowly: about 69% at 12 attempts, 79% at
16, 85% at 20, and 90% would need 24 attempts, which is longer than the
app's 300s timeout allows.

### How much to trust this number

Treat it as a measurement of one device, not as a property of the
exploit.

- **One device, one build.** Every run was on a single Echo Show 15
  running `PS75751.7809N` with kernel `5.4.86-ab7`. The deposit depends
  on heap and slab state, which the kernel build, the boot
  configuration, prior allocations and uptime all affect.
- **Your rate may be very different.** The 95% interval for this one
  device already spans 54% to 83%, and that interval describes this
  device only. A different unit or a different Fire OS build could sit
  outside it entirely, in either direction.
- **It varies run to run.** Three batches of runs came in at 80%, 75%
  and 65% on the same hardware with the same payload. That spread is
  consistent with chance, but it shows the figure is not stable.
- **34 runs is a modest sample.** Enough to rule out a rate near 100%
  and to show that raising the cap is not a quick fix. Not enough to
  predict your device.

Expect it to usually work within a dozen attempts and sometimes need a
reboot and another go. If you measure your own device with
`tools/measure.sh`, your number is the one that applies to you.

A run that fails needs a reboot before the next attempt.

```sh
tools/measure.sh 10
```

Each run reboots the device first, triggers the run, and records the
outcome to `tools/results/runs.csv` as `rooted`, `failed`, `no result`,
`panic`, `timeout` or `not started`, along with the
`slide child signal r=… wr=…` line, the attempt that landed, and the
elapsed time. Reboots are not optional: a failed run leaves parked
kernel threads, so a run without a fresh boot would measure something
else.

Two lines in `ghost_run.log` are easy to misread. `slide child park
r=1 wr=0` also appears in successful runs, because it is the cleanup
thread parking after root is established, so it does not mean failure.
`slide_dep cfi ok attempt=N` is the line that marks a landed deposit;
`slide_dep cfi miss attempt=N step=4` is the line that marks a miss.

## The exploit

The app runs the payload with:

```
GHOST_STAGE=slide_dep GHOST_WAITER_CORE=2 GHOST_PARK=1 GHOST_FOPS_TRUE=1 ./ghostpw
```

`slide_dep` makes up to 12 attempts of the proven slide trio, then uses
the deposited fake `file_operations` table as an arbitrary kernel
read/write to patch a helper child's cred to uid 0 with full caps, start
`ghost_rootd`, and set SELinux permissive. A failed attempt can panic the
kernel.

Started with no `GHOST_STAGE`, `./ghostpw` takes the older
`run_exploit()` path (KernelSnitch plus the pselect route). That route
does not produce a usable deposit on this target; the app always uses
`slide_dep`. `GHOST_STAGE=slide` only leaks the kernel base. See
[docs/DEVICE.md](docs/DEVICE.md) for the recipe, the environment knobs
and what the logs mean.

## Contributing

Issues and pull requests are both welcome.

A pull request usually gets merged faster than an issue gets fixed,
simply because the work is already done, so if you know the fix, send
it. If you would rather report the problem, that is useful too: a clear
report is often what makes a fix possible.

For anything about a run going wrong, include your device and build
fingerprint, the relevant `ghost_run.log` tail, and the
`slide child park r=… wr=…` line. Those three turn "it didn't work" into
something actionable, since the exploit fails probabilistically by
design.

## Prior work and sources

This project stands on published work: the ODM-partition root method
comes from the Echo Show 8 Gen 3 ("rhodes") root thread on XDA, the
below-Android hardware facts from the DFRWS teardown of this exact
model, the exploit and its Amlogic port history from NebuSec and
R0rt1z2, and the firmware analyzed here from FTVDB's records.
[CREDITS.md](CREDITS.md) names all of them, with links. Amazon
firmware is always linked, never mirrored in this repository.

## License

GPL-3.0, see [LICENSE](LICENSE). Upstream IonStack is Apache-2.0, see
[CREDITS.md](CREDITS.md).
