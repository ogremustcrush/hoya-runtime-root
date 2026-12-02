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

Three things, each idempotent, so re-running after a partial failure is safe:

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
   shell that ENFORCES the app's grant list (APP.md, *Enforcement*;
   exempt: uid 0, the adb shell, and the app itself). Aarch64 static
   musl by deliberate choice (see *Why this binary*). Its `security.selinux`
   xattr is set in the image to `u:object_r:hoya_su_exec:s0`, the label that
   item 3 transitions on; the two change together (see *Building the image*).
3. **`/odm/etc/selinux/odm_sepolicy.cil`** — the S3b four (let the adb shell
   execute a `shell_data_file`-labelled binary it gains uid 0 through, and make
   the `shell`/`adbd` domains permissive) plus a `hoya_su_exec` file type and a
   dedicated permissive `hoya_su` domain that app-domain execs transition into
   (canonical text: `persist/odm_sepolicy.cil`),
   **plus removal of**
   `/odm/etc/selinux/precompiled_sepolicy` and its
   `.plat_and_mapping.sha256` companion.**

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
transition: the caller keeps its own domain and the grant list is never consulted
for the app path. Nothing on the device reports that. Check it with `ls -Z
/odm/bin/su` on the first boot after changing either half.

**Ship it under both names if the image may run on an unlocked or engineering unit.** Init
loads either the normal set or the `rootable_` set, never both, and the ODM half of the second is
`/odm/etc/selinux/rootable_odm_sepolicy.cil`. Carrying the file only as `odm_sepolicy.cil` means the
su domain quietly does not exist on a unit that boots rootable — enforcer still setuid, no
transition, grant list unread, nothing logged.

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
