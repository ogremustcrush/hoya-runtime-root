# Persistent root

The exploit roots the **current boot**. This makes root survive reboot, by
writing to the one partition on this device that is designed to be extended:
`/odm`. Everything below was measured on `hoya_ftv` PS75741/7082; the
mechanism is the one the `rhodes` (Echo Show 8 Gen 3) root uses.

After a successful "Persist root" (in the Runner app) **and one reboot**:

```sh
adb connect <device-ip>:5555
adb shell /odm/bin/su
# id
uid=0(root) gid=2000(shell) … context=u:r:shell:s0
```

from a plain, unprivileged adb shell, every boot, with no exploit run. The
device still boots enforcing — only the `shell`/`adbd` SELinux domains are
permissive, which is what buys raw block-device access and `ctl.start` from
adb. `getenforce` still says `Enforcing`.

## What the action writes

Four things, each idempotent, so re-running after a partial failure is safe
(item 4 ships with the full image; the in-app action writes 1–3):

1. **`idme fos_flags |= 0x1`** — the device's own "ADB" flag. adbd then
   listens on TCP 5555 from every boot with whatever key is in
   `/data/misc/adb/adb_keys` at the last write. (`idme` writes to a
   partition read by u-boot; changes take effect at the next boot, never
   during the current one.)
   *This product's real bit table, from its own `/init.fosflags.sh`:*
   `0x1` ADB, `0x4` console, `0x8` ramdump, `0x10` verbosity, `0x20`
   adb-auth-disable, `0x100` boot-dexopt. The `0x2` ADB-root and `0x80` verity-off bits do
   have real consumers in `/init`, but each one is ANDed with the same condition:
   `amzn_is_root_allowed()` tests `fos_flags & 0x2`, and `amzn_is_dev_unlocked()` scans
   `/proc/cmdline` for `androidboot.prod=0` or `androidboot.unlocked_kernel=true`
   (`findings.md` pass 76 addendum 13). On a retail, locked unit neither string appears —
   `prod=0` needs an efuse-set engineering part — so the bits do nothing *here*. Read them
   from `/proc/idme/fos_flags`, not `getprop`: init never exports them.
2. **`/odm/bin/su`** — mode `04755`, the `persist/` binary: a setuid root
   shell for the exec path, gated as APP.md's *Enforcement* describes
   (a caller already at real uid 0 is exempt; everyone else — including
   the adb shell, uid 2000 here, measured — needs the delegation
   certificate file). Aarch64 static
   musl by deliberate choice (see *Why this binary*). Its `security.selinux`
   xattr is set in the image to `u:object_r:hoya_su_exec:s0`, the label that
   item 3 transitions on; the two change together (see *Building the image*).
3. **`/odm/etc/selinux/odm_sepolicy.cil`** — the S3b four (let the adb shell
   execute a `shell_data_file`-labelled binary it gains uid 0 through, and make
   the `shell`/`adbd` domains permissive) plus a `hoya_su_exec` file type and a
   dedicated permissive `hoya_su` domain. That domain is where the root daemon
   runs (see *The root daemon*) — app domains cannot exec into it or anything
   else; the platform policy closes app exec transitions categorically, which
   is exactly why the daemon exists (canonical text: `persist/odm_sepolicy.cil`),
   **plus removal of**
   `/odm/etc/selinux/precompiled_sepolicy` and its
   `.plat_and_mapping.sha256` companion.**
4. **`/odm/bin/hoya-sud` + `/odm/etc/init/hoya-sud.rc`** — the root daemon
   (`0100755`, labelled `hoya_su_exec` like `su`) and its init service
   (`0100644`, `vendor_configs_file`, explicit `seclabel u:r:hoya_su:s0`).
   This is what makes root reachable **from apps**. The in-app **Persist
   root** action predates the daemon and stages items 1–3 only; the full
   persistent image (the one this project ships) includes the daemon. A
   device with only items 1–3 has the adb root path but not app root.

The removal is not optional bookkeeping — it is the load-bearing half. Init
compares a stored hash of the *platform* policy against the precompiled ODM
policy and, when it matches, loads the precompiled blob and never looks at
any `.cil` source. Adding the CIL alone is a measured **no-op**; deleting
the pair forces the from-source compile that includes our CIL. (Four lines
add a permissive flag and a few allow rules; the device's boot time with
compiled-from-source policy is unchanged to within measurement noise.)

Before the first write, the current `/odm` is copied to
`/data/local/tmp/hoya-odm-backup.bin`, so rollback is always available even
if the very first persist attempt is interrupted.

## Building the image

What the action writes is a filesystem image, built offline with `debugfs -w`
against a copy of the partition: `rm` the old file, `write` the new one,
`set_inode_field <path> mode 0104755` with uid and gid 0, and `ea_set <path>
security.selinux -f <value-file>` to label `/odm/bin/su`
`u:object_r:hoya_su_exec:s0`. Then `e2fsck -fn` must come back clean, and the
SHA-256 is recorded next to the image.

**The label and the CIL are one change, not two.** The policy transitions on the
file's *label*, so a policy that names `hoya_su_exec` above a binary labelled
anything else still runs the enforcer (setuid does not care) but performs no
transition: the caller keeps its own domain and the root path is silently dead. Nothing on the device reports that. Check it with `ls -Z
/odm/bin/su` on the first boot after changing either half. The same debugfs
steps place the daemon: `bin/hoya-sud` written at `0100755` and labelled
`hoya_su_exec` like `su`, `etc/init/hoya-sud.rc` at `0100644` labelled
`vendor_configs_file` (the label the device's own `/odm` init scripts carry —
match each new file to its proven neighbour, never guess).

**Ship it under both names if the image may run on an unlocked or engineering unit.** Init
loads either the normal set or the `rootable_` set, never both, and the ODM half of the second is
`/odm/etc/selinux/rootable_odm_sepolicy.cil`. Carrying the file only as `odm_sepolicy.cil` means the
su domain quietly does not exist on a unit that boots rootable — enforcer still setuid, no
transition, daemon never started, nothing logged.

**Compile the CIL before the image ships.** Init hands this file to the same
`secilc` run as the platform and vendor policy, so one line that will not parse
leaves the device with no policy at boot: no console, no adb, and no fastboot
write to undo it, because the unit never reaches userspace. That is not
hypothetical — an earlier version of this file declared `su` and `su_exec`, which
the platform policy already declares, and the device boot-looped until the
partition was rewritten. A current `secilc` (built from source; distribution
packages are generally too old to parse Android policy) against the device's own
extracted base is the gate:

```bash
secilc -c 28 -M true -o /dev/null plat_sepolicy.cil plat_pub_versioned.cil \
    mapping/28.0.0.cil vendor_sepolicy.cil fireos_sepolicy.cil odm_sepolicy.cil
```

Non-platform CIL declares **nothing the platform already declares**, and uses CIL's
own keywords (`typetransition`, not checkpolicy's `type_transition`). Owning your
names is also how Amazon does it: this device's `fireos_sepolicy.cil` carries
`hoya_ftv` and `hoya_daily_metrics_service`.

## The root daemon (`hoya-sud`)

**Why it exists:** an app on this build cannot become root by exec'ing a
labelled binary — the `shell` domain is typebound (`app.te:437`) and
`untrusted_app` is neverallow'd off several `*_exec` families
(`domain.te:1225`); three neverallow families total close the app →
`/odm/bin/su` transition, for every app, signed by anyone. That verdict
was measured against this device's own extracted policy, and it is the
whole reason root-for-apps is a socket service instead of a file. The
only domain escape the platform itself blesses is the labelled-service
pattern: init starts a service whose `seclabel` names a domain, and an
explicit `seclabel` is a FORCED transition the treble families do not
bind. So init launches `hoya-sud --listen` in the permissive `hoya_su`
domain (`persist/hoya-sud.rc`), from `on post-fs-data` — a built-in
trigger, because a service with only a `class main` start sits disabled
when other services defer boot completion.

**Contract:** abstract unix socket `@hoya-root`, one request per
connection: the command script on the stream, output on the same socket,
close is the delimiter (a refusal's only status is the close; exec mode's
exit 126 has no channel here). Serial by design (backlog 8), 10 s read
timeout, 30 s alarm that SIGKILLs the child's whole **process group** —
measured: killing only the shell left a `sleep` grandchild holding the
pipe open for the full alarm window. `hoya-sud --probe id` is the
built-in client; the Runner app speaks the same protocol through
`LocalSocket`, and a root command from the adb shell is
`echo 'cmd' | /odm/bin/su`, unchanged.

**Policy it needs:** the domain touches framework services (the point of
root here — `settings`, `svc`, `dumpsys`, `pm`), and a fresh domain doing
that needs four rule families, each an independent check:
servicemanager caller-identity reads, the treble escape
(`binder_in_vendor_violators`; `domain.te:640`/`:673` otherwise forbid
vendor domains from `service:find` and servicemanager binder outright),
`fd:use`, and `fifo_file:write` **in each named service's type** against
ours. And because app callers carry per-app MCS categories, the daemon
must be `mlstrustedsubject` — the same treatment every AOSP app-facing
daemon (logd, tombstoned, adbd) has. RULE, measured the hard way: audit
such a socket against NEVERALLOWS *and* MLSCONSTRAINTS *and* the service
side; each can deny alone.

**Gate:** a caller already at real uid 0 is exempt; everyone else —
including the adb shell, which is uid 2000 on this unit (measured) — is
allowed iff `/data/local/tmp/hoya-su-allow` lists a certificate compiled
into the binary (APP.md, *Enforcement*). The file therefore gates every
not-yet-root path at once, including the adb-shell `su`; deleting it is
a kill switch that is instantly reversible from a plain adb shell,
because `/data/local/tmp` is writable by that shell too.

**Verified as shipped:** the daemon domain appears in `id` output through
the app path (`context=u:r:hoya_su:s0`), the admin battery (services,
dumps, settings, pm) runs green through it, and the watchdog fired on
device. Like the CIL, its two half-changes (binary + `.rc`, policy) must
ship together, under both names if the image may run on an unlocked or
engineering unit (`rootable_odm_sepolicy.cil`).

## Why `/odm` and why these writes work

Measured properties of this device that make the whole approach legal:

- `/odm` mounts as plain ext4, **without dm-verity and without `nosuid`**,
  so a setuid binary there takes effect. Nothing else in the verified chain
  gives you that.
- The GPT partition node boots **read-only at the kernel level** (unlike
  `misc`, which is writable and is why the BCB works). `blockdev --setrw`
  clears it — the ioctl works for real root; the sysfs `ro` node is
  SELinux-denied even for root, and toybox `dd` has `conv=` compiled out,
  so plain `bs=` writes only.
- `/init` reads `/odm/etc/selinux/*.cil` and scans `/odm/etc/init/` —
  extensions are expected to live here.

If `mount -o remount,rw /odm` ever fails on a unit, the whole flow is also
possible as a full-partition image (dump `/dev/block/odm`, inject the same
three changes with a host-side ext4 tool, `blockdev --setrw` + `dd` it
back). We keep the in-place path in the app because it adapts to the
partition the user actually has instead of shipping someone else's.

## Rollback

Any root (this `su`, or a fresh exploit run) can undo any state:

```sh
blockdev --setrw /dev/block/odm
dd if=/data/local/tmp/hoya-odm-backup.bin of=/dev/block/odm bs=8388608 count=1
sync; reboot
```

Keep that backup file; it is the pre-persist state of *your* unit,
produced before the first write.

## Why this binary (`persist/` → `assets/su`)

A 32-bit static-pie NDK binary — even one built with `-static -no-pie`,
because the NDK silently ignores `-no-pie` for that target — is rejected by
this device's ARM Bionic linker: `executable's TLS segment is underaligned:
alignment is 8 (skew 0), needs to be at least 32 for ARM Bionic`. The same
device runs the exploit payload (aarch64, static, musl) happily, so `su`
uses that exact recipe: no interpreter needed, no PT_LOAD alignment story,
one small binary that is its own installer (run it as a non-root user and
it copies itself to the first writable target, `chmod 4755`, and execs the
installed copy).

`/system/bin/su`-style argument handling is deliberately absent: read a
command from stdin, get its output (`echo 'id' | /odm/bin/su`). A tty
session is available via the network shell on port 4444 from an exploit
root, or interactively through `adb shell /odm/bin/su` when the D-pad
doesn't reach a keyboard.

The daemon is the same source and the same recipe: `persist/build.sh`
compiles the one file twice, the second binary linked with
`-DSUD_LISTEN_DEFAULT` so `hoya-sud` listens by name and `su` execs by
name (`--listen`/`--exec` force either, for testing both personas from
either file).

## Firmware scope

Tested on **PS75741/7082 only** — the same single-device caveat as the
rest of this repository. The CIL names only `shell`, `adbd`,
`shell_data_file` and `sepolicy_file`, all of which are AOSP-generic and
present in this product line's shipped policies; the file layout it touches
(`precompiled_sepolicy` in `/odm/etc/selinux/`) is Amazon-standard on the
devices we have inspected. The `su` file gets a `chcon` attempt to
`u:object_r:shell_data_file:s0`; where SELinux xattrs behave differently on
another build, that is the first thing to check if the shell cannot exec
the binary (a `VERIFY-MISMATCH` or a refusal to execute points at labels,
while a `remount rw failed` points at the image path above).
