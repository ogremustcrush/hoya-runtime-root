# Credits and provenance

Upstream licenses are preserved; see LICENSE (GPL-3.0) for the combined
work, `LICENSES/Apache-2.0.txt` for the upstream exploit, and
`LICENSES/MIT-KernelSnitch.txt` for the leak helpers.

## Upstream exploit: GhostLock / IonStack (CVE-2026-43499)

- **Source**: https://github.com/NebuSec/CyberMeowfia,
  `IonStack/CVE-2026-43499/exploit/`
- **Authors**: NebuSec / CyberMeowfia
- **License**: Apache License 2.0 (`LICENSES/Apache-2.0.txt`)
- **CVE**: CVE-2026-43499, Linux kernel `futex` priority-inheritance requeue
  use-after-free, exploited here as a kernel LPE on the Amazon Echo Show 15
  (`hoya`, Fire OS 7 / Android 9, kernel 5.4.86-ab7).

## KernelSnitch

- `exploit/src/kernelsnitch/`: ASLR slide leak helpers derived from
  KernelSnitch (https://github.com/isec-tugraz/KernelSnitch, NDSS 2025).
  Bundled headers only; `futex_hash.h` carries the Bob Jenkins and
  Jozsef Kadlecsik copyright notices. MIT License, Copyright 2024 Lukas
  Maar (`LICENSES/MIT-KernelSnitch.txt`).

## Device-specific modifications (this repository)

- `exploit/src/targets/hoya-PS75741.7082N/`: target offsets, KASLR
  profile and build constants for the Echo Show 15 (`hoya_ftv`, firmware
  `PS75751.7809N`; the directory name is the upstream target label).
- Hardened-usercopy bypass: swap the target slab page's `slab_cache` to
  `kmalloc-4k` and widen the real cache's `useroffset/usersize`.
- `exploit/src/root.c`: persistent `ghost_rootd` command daemon; the
  mailbox directory resolves from `GHOST_ROOTDIR`, then `/proc/self/exe`,
  then the cwd, so the same binary works from any app's files dir.
- `oom_score_adj` self-tuning: the spray counts are calibrated for the
  diag app's `oom_score_adj=200` (foreground-service class).
- `exploit/src/pipe.c`: pipe-based physrw helpers for kernels with the
  `PIPE_BUF_FLAG_CAN_MERGE` write path. The `slide_dep` path does not use
  them; its arbitrary read/write comes from the forged configfs buffer
  (`configfs_read_file` / `configfs_write_bin_file`).

## Companion app

- `app/`: "GhostLock Runner" (`dev.ghostlock.runner`), a plain-Java
  Android app (no Gradle, no native code) that ships the `ghostpw`
  payload as an asset, runs it as a foreground service at the tuned
  `oom_score_adj`, and proxies the `rootcmd`/`rootout` mailbox over TCP
  for LAN access.

## Prior work, devices, and sources this project stands on

The technical path here was assembled from published work more than from
dead ends of our own. In rough order of how much it moved us forward:

- **The Echo Show 8 Gen 3 ("rhodes") root thread on XDA, by Vowed**
  (`[ROOT][SYSTEM][HARDWARE]`): the ODM-partition root method — a setuid
  `su` on the only unverified, non-`nosuid` partition plus an ODM
  `sepolicy.cil` — is theirs; it is what [docs/PERSIST.md](docs/PERSIST.md)
  ships for hoya, and their note that the approach should extend to the
  Show 15 family is why we tried it. Their thread also first showed the
  `rootable_*` policy sets Amazon ships, which corroborated the method on
  this product line.
- **`jcrasselt/amazon-echo-show-15` (DFRWS USA 2024)** — the teardown of
  this exact model. Their findings (fastboot entry = Volume-down at
  power-on, the UART pad map, and a U-Boot console that starts but
  refuses commands) defined which below-Android paths were even worth
  probing, and independently match the u-boot command gate measured in
  [docs/UNLOCK.md](docs/UNLOCK.md).
- **The GhostLock port line for Amlogic Fire OS devices, by R0rt1z2**
  (github.com/r0rt1z2) — the 5.4-era target profiles seeded our offset
  tables, and the working Fire Cube 3 ("gazelle") root binary and unlock
  package were read as the reference shape of a finished port on
  sibling hardware; [docs/UNLOCK.md](docs/UNLOCK.md)'s write-path matrix
  argues against that precedent directly.
- **FTVDB's Fire firmware records** — the download URLs for this unit's
  exact `PS75741/7082` package came from there; the kernel, the shipped
  Appstore client, and the trust store analyzed for this project all came
  from that package, not from reading the unit's eMMC.
- **The eMudhra mis-issuance incident (2020)** — the CA incident report
  and the public analyses of it are the reason a private intermediate key
  behind this product line's trust chain is publicly recoverable, which
  is what makes the store round's served certificate (`network-pi/certs/`)
  possible at all. The chain and its leaf key here are minted fixtures,
  not secrets — anyone can mint the same.
- **Amlogic's GPL U-Boot sources** (`common/cmd_bcb.c` in their public
  trees) — the authoritative shape of the `misc`-partition BCB record that
  the bootloader's `bcb uboot-command` path reads and executes.
- **`BookCatKid/hoya-runtime-root`** — the parent of this fork; the
  hoya-targeted exploit, the Runner app, and the measurement discipline
  of its docs are upstream's work.
- **Community threads consulted at the start** (XDA threads on
  Echo/Fire devices on the same SoC family, and a home-automation forum
  thread on hoya's update endpoints) — none solved anything here, but
  several ruled costs out early, which is its own kind of help.

If something of yours belongs on this list and is missing, open an issue
or a PR — this list is meant to be complete.
