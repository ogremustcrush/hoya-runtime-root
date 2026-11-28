# State of the device, for anyone working toward an unlock

Everything measured on an Echo Show 15 Gen 1 (`hoya_ftv` / AEOHY, Amlogic
t7 "POP1-C") PS75741/7082 that bears on unlocking the bootloader, plus what
was tried and how it answered. Statements marked **measured** were verified
directly on this unit; everything else is a sourced external observation.
If you find something wrong here, please open an issue — this document is
the project's memory.

**The short version:** every write path below Android is blocked by a
software gate inside the (partly encrypted) u-boot; every *execute* path
below Android is blocked too (no console, no USB, no DFU entry). There is
no known way to make the bootloader accept a new bootloader without already
having accepted one. What *is* fully open: the Android-level view, all
data/partition writes with root, the idme store, the BCB, and — via
[docs/PERSIST.md](PERSIST.md) — persistent root. The gate itself is
believable patchable code, and the Cube 3 (`gazelle`) precedent shows
Amazon shipping exactly that kind of patch.

## Device and firmware identity

| | |
|---|---|
| Product | Echo Show 15 (1st gen, 2021), codename `hoya`, `ro.product.device=hoya_ftv` |
| SoC | Amlogic t7 family ("POP1-C"); u-boot is 32-bit ARM, kernel aarch64 |
| Firmware tested | FireOS PS75741/7082 (kernel `5.4.86-ab27`, Android 9 API 28) |
| Verified boot | system/vendor via dm-verity (`root=/dev/dm-0`); **bootloader ARB disabled** (`androidboot.arb_enabled=0`, measured); eMMC RPMB in use |
| Partition table | GPT on eMMC `mmcblk0`; hardware boot partitions `mmcblk0boot0/1` are 8 MiB each |

## Bootloader eras (both measured, one unit)

The factory-installed bootloader is a build tagged
`U-Boot.2019.01.(Feb.25.2022)` (idme stamp `SC2-202202250121BBST`… era
`2022`). The PS7500 OTA package carries a **newer** build tagged
`(Nov.26.2025)`. Both were installed and booted on the same unit:

- Swap is a raw `dd` of the 8 MiB hardware partition (`u-boot.bin.signed`
  goes into `mmcblk0boot0/1` at offset `0x200`, which the hardware
  partition holds verbatim). Byte-exact restore verified by hash. There is
  no anti-rollback fuse standing in the way (ARB off, measured).
- **Bootloader-identity readout without fastboot:** `androidboot.UbootBuildTag`
  appears in `/proc/cmdline` once you have any root.
- Everything relevant about the write gate is **era-independent** (below):
  both eras block all the same writes. The eras do differ in their
  *default environment*: only the 2025 build's env was compared in detail;
  the 2022 env (the factory one) contains the `bcb`/recovery hooks used
  below and is fully extracted in this repo's history.

## The partition-map inside the bootloader package (measured)

```
u-boot.bin.signed (3,248,128 B, identical size and static header in every
  hoya OTA from 2022 to 2025 — no version gate in the package itself)
  ├─ [0x0000] package header (size, key-blob pointer, CRC)
  ├─ [0x0200] BL2/BL30 area, plaintext first ~5.5 KiB
  └─ remainder: BL33 (u-boot proper + default env) — ENCRYPTED
mmcblk0boot0 = stream header + the package verbatim
mmcblk0boot1 = the *installed* rendering:
  ├─ lower .text, ALL .rodata (env defaults, strings), plaintext
  ├─ upper .text + .data: efuse-key AES encrypted (this is where the
  │   fastboot/bcb/amzn command-gate code lives)
  └─ [0x7E7000] the idme backup store ("beefdeed2.1" blob)
```

- The encrypted upper half is the same key for every hoya unit and every
  package (the packages are not per-device encrypted); the key is not
  inside the hoya package (the public `raven` recipe — plaintext key in
  BL30 — was scanned for and is absent).
- The **compiled-in default environment is the live environment**: no
  stored env copy exists anywhere in storage (grep-verified). That is why
  env-level behavior is fully auditable offline from `boot1` — the whole
  default env with the `preboot`, `bcb`, `recovery_from_*` chains is
  readable without any keys.

## Write paths — what was tried, what answered

### fastboot (both eras)

Entry works: hold Volume-down through power-on (a preboot GPIO check;
`fastboot reboot` works). The `getvar` tables of both eras differ in
exactly one line, `version-bootloader`. `unlocked: yes` and
`unlock_status: 0` are present on both and **decorative** — nothing is
unlocked.

```
> fastboot flash misc misc.img          (also tried: flash boot, flash with
                                          byte-identical content)
Sending 'misc' (1088 KB)                  OKAY [  0.001s]
Writing 'misc'                            FAILED (remote: 'FAILblocked command')
```

*Every* fastboot write fails at the commit, on both eras, even writing the
identical bytes back. The block is not the content, not the partition, and
not ARB — it is a command-level gate in the encrypted u-boot region. The
corresponding lockdown strings (an Amazon-specific restriction layer, same
family as the publicly visible `amzn_fastboot_lockdown` / lockdown-whitelist
code on other Amazon Amlogic products) sit at plaintext `boot1` offsets
(e.g. the blocked-command message near `0x2aaa7d`) if you want to anchor a
disassembly hunt from them.

`fastboot oem` itself: the standard `oem idme ?` surface (visible on
other Amazon products, per the raven docs) was **not probed** on hoya;
that is a cheap open test.

### One-time unlock (OTU)

The `getvar` table exports `otu_code`, and this unit reports an
`unlock_code`. Amazon does not issue unlock codes for Echo devices (they
never have for this product line), so the OTU path is closed in practice.
The code is recorded privately; nothing here depends on it.

### Below-Android USB ("recovery from disk")

The default env has the standard Amlogic chain and it **runs**:
`preboot` executes `bcb uboot-command` every boot, and the `bcb` command's
own help text (plaintext in `boot1` at `0x2c24b5`) defines the misc format
— three fields: a marker line (`uboot-command`), `N/A`, then the command
text, which is executed. Proven live with a USB-independent marker: putting
`setenv boot_ur 1;saveenv;run recovery_from_udisk` in the misc command
field produced the saved env variable on the next boot — **the BCB →
run_command chain demonstrably fires**.

What fails is `usb start 0`: with a correct Micro-OTG adapter (ID pin
grounded — plain USB-C cables cannot signal host role on this port) and an
**externally powered** flash drive, u-boot enumerates nothing, while the
same drive + adapter enumerate perfectly under Android's host mode. The
device's own VBUS rail also stays off in u-boot for an unpowered drive.
There is no UART console to see *why* (the panel is not opened here), and
note the independent corroboration that the u-boot console itself is dead:
the forensics team at [`jcrasselt/amazon-echo-show-15`](https://github.com/jcrasselt/amazon-echo-show-15)
wired UART and found "all commands are blocked, even those suggested by
Tab". So below Android there is no console, no disk, no writable fastboot.
One consequence worth internalizing: **there is no recovery path for a bad
below-Android write** — except that a bad *bootloader* write is impossible
in the first place (fastboot blocks it) and hardware partitions can only be
changed from Android root, where you always have a second chance.

### The bootrom / DFU question

Amlogic bootroms of some families have a USB download-mode vulnerability
(the Chromecast/raven story). The same researcher who built the Cube 3
(`gazelle`) unlock — t7-adjacent hardware like hoya — did **not** use that
route there, which strongly suggests the bug is absent from this generation.
Not directly tested: entering DFU on raven required an I²C trick on the
HDMI bus; hoya's HDMI is an input, and this project has not probed whether
any hardware path pulls the bootrom into download mode. Treat DFU as
unlikely and unproven, not as a to-do item before the cheap tests below.

### idme (the device-variable store)

Fully readable/writable from Android root (`/vendor/bin/idme`, ~8-byte
value slots; changes apply at the next boot; lives at `boot1+0x7E7000`).
Measured specifics:

- `fos_flags` bit table, from the device's own `/init.fosflags.sh`:
  `0x1` ADB-on-TCP, `0x4` console, `0x8` ramdump, `0x10` verbosity,
  `0x20` adb-auth-disable, `0x100` boot-dexopt. The `0x2` (adb-root) and
  `0x80` (verity-off) bits that other FireTV docs list are **inert** here.
- `dev_flags` does *not* act as a SELinux switch on hoya (both the numeric
  raven-style value and the `permissive` string form were measured; the
  string truncates to 8 chars, the number is ignored, boot stays
  `androidboot.selinux=enforcing`). The `EnableSelinux` env variable is a
  plain variable on this build; the boot-time switch is not wired to idme.
- `usr_flags` is unused by any shipped env code — a free scratch field if
  you need one (but note: `idme` is **not** available as a u-boot CLI
  command, only as an Android binary and fastboot-OEM handler, so a
  "tick a counter from u-boot script" trick must use `saveenv` instead —
  which works, see the BCB paragraph).

### Writes from Android with root (all work)

With root — runtime or persistent — every partition node is writable after
`blockdev --setrw` (GPT partitions boot kernel-read-only; `misc` is the
notable exception, which is why the BCB round-trip works even without
root). Verified written and read back byte-exact: `misc`, `odm` (full
8 MiB), `mmcblk0boot0`, `mmcblk0boot1` (8 MiB each), i.e. even the
bootloader partitions *from the running system*, with hash-verified
restore. What a future unlock author needs is not a write path — Android
root writes anything — it is a write path *below* Android, and that one is
closed until fastboot says yes.

## What a root unlocks, and its limits (see PERSIST.md)

Runtime root = this app's exploit. Persistent root = the `/odm` install
(shipped in this repo). Neither touches verified boot: `/system` and
`/vendor` stay verity'd and enforcing (except the permissive adb domains),
and the boot image is untouched. Things root cannot currently reach, in
this order of interest:

1. Replacing `boot.img` (never written; unknown whether the bootloader
   even verifies it — a custom-kernel test would settle both, and the
   known-good permissive recipe on this family is appending
   `androidboot.selinux=permissive` to the boot image's extra cmdline).
2. Replacing the bootloader — the whole point of the gate above.
3. Anything requiring below-Android USB (no hardware path works).

## The adjacent models, and why they don't transfer verbatim

- **`gazelle` (Cube 3)**: unlocked by flashing the *official* PS7646 ("v3")
  boot package whose u-boot predates the restriction hardening, plus a
  modified MPT (partition table) and small companion writes. Two lessons
  port directly: (a) the restriction layer is patchable *code*, not
  efuses — the package ships a ~28-byte runtime patch to BL33 doing
  exactly "unblock the commands"; (b) the gate's design is a command
  whitelist. The package itself does not: the DDR/board init differs.
- **`raven` (Cube 2)**: bootrom exploit + AES keys found in SRAM and in
  plaintext BL30. The key locations do not repeat on hoya (measured: no
  plaintext key region; the BL2/BL30 layer differs by generation).
- **`rhodes` (Show 8 Gen 3)**: the ODM-partition root method this repo
  ships. Same product line, same partition philosophy as hoya.

## Open questions, roughly ordered by cost

1. **The gate's deciding input** (fastboot): the deciding code is in the
   encrypted upper `.text`, but its anchors are in plaintext (the
   messages, the lockdown-style strings). A working example of the patch
   exists in the gazelle package. Decoding *what makes one build allowed
   and ours blocked* is offline RE work; flashing whatever comes back is
   blocked until fastboot accepts a write — so this question is currently
   research, not procedure.
2. **`fastboot oem` surface on hoya**: cheap probe (is there an
   `oem idme` or any OEM command that can flip a flag the gate reads?).
3. **Custom `boot.img`**: does the bootloader verify the boot image at all?
   One careful, reversible experiment (Android writes it back exactly, so
   the only risk is a boot failure with no below-Android rescue — which on
   *this* partition is recoverable from Android only if the unit still
   boots; treat it as the riskiest write on the list despite the tiny
   bytes involved).
4. **DFU**: hardware work, low prior, high payoff if it exists.

## Reproduction notes (the sharp edges, all learned the hard way)

- Wireless adb needs `adb connect <ip>:5555` each session; with an
  exploit-root daemon, restarting adbd **rewrites** `/data/misc/adb/adb_keys`
  — re-append your `~/.android/adbkey.pub` from a root shell and
  `pkill adbd` if authentication suddenly fails.
- Warm reboot that works everywhere: `echo b > /proc/sysrq-trigger` from
  root (`reboot`/`svc power reboot` do not; property `sys.powerctl` is
  refused by property ACLs even from the root domain unless the policy
  grants it).
- Device-side toybox `dd`: no `conv=`, no `1M` suffixes — byte-sized `bs=`
  only. Piping commands to a root shell through network tools that
  translate newlines (CRLF) silently corrupts numeric arguments; feed
  heredocs or quote.
- `idme` values are ~8 bytes; longer values are silently truncated.
- The misc partition: LBA 233472, 0x800 blocks; `bcb-message.py`-style
  three-field layout as quoted above; this variant does **not** clear the
  BCB after running it (an intact BCB is not evidence it didn't run).
- Fastboot entry on this unit is Vol-down-at-power-on; a BCB
  `command=bootloader`-style request is *not* honored into fastboot.
