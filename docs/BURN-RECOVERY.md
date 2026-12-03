# Recovering a bootlooping Echo Show 15 (hoya) through burn mode

Applies to the 2021 AEOHY ("hoya"), tested on PS75741/7082 with its stock `U-Boot 2019.01
(Feb 25 2022)` build. This is the path that recovered a unit after a bad `/odm` SELinux policy
write put it in a boot loop — no unlock token and no factory reset were needed, and the partition
written was `/odm` itself.

## What you need

- A USB-UART adapter and three wires (TX, RX, GND) to the debug UART pads. The console runs at
  **921600 8N1**, not 115200 — there is no baud switch; every stage, including the kernel's
  `console=`, uses 921600. Cheap adapters drop bytes; capture to a file rather than a terminal.
- A Windows PC (the vendor burn tool is Windows-only) with the Amlogic USB driver — the
  `android_winusb.inf` from the Amlogic driver package (bundled with current USB Burning Tool
  releases) binds `VID_1B8E&PID_C004` as WinUSB.
- A known-good image of whatever partition you need to restore, and the sha256 you took of it.

## Steps

1. Wire the UART. Power on: you should see the BL2 / BL2E / BL31 / U-Boot banners. If they are
   garbled, check TX/RX are swapped and the baud is 921600.
2. Power-cycle again and send Enter repeatedly to interrupt autoboot. The prompt is `hoya#`.
3. Expect a locked console: only `fastboot`, `reset`, `onetimeunlock` and `reboot` execute. Any
   other command prints `I'm sorry, but command <x> is blocked`. That is normal on a locked
   retail unit — it is not the failure you are looking for.
4. Run:

   ```
   reboot update
   ```

   This runs the vendor `update=` chain, whose first step (`usb_burning` → `adnl 1000`) brings up
   the Amlogic DNL burning gadget. About five seconds later the PC enumerates
   `USB\VID_1B8E&PID_C004` (friendly name "DNL", serial = the chip ID printed in the BL2 banner).
   The panel shows a fastboot-like screen — judge the mode by the USB enumeration, not by the
   display. `fastboot.exe getvar:*` answers on this gadget, but `fastboot flash` does not exist
   in it; a real write needs the burn protocol below.
5. Write the partition through the burn protocol. Either use a **current** Amlogic USB Burning
   Tool with a config that lists only the partition you want to restore (see the tool caveats),
   or any client of the protocol, which in full is:

   ```
   getvar:identify                                   -> OKAY + 8 bytes (major 6 on T7)
   oem setvar burnsteps 0xc0041030                   (bookkeeping; optional)
   oem disk_initial 0                                -> storage up, no erase (arg 0)
   oem mwrite <size-hex> normal store <partition>
       loop: <- DATAOUT <len>:<offset>  -> send <len> bytes -> send 4-byte sum checksum
       <- OKAY
   oem verify sha1sum <hex-of-sha1-of-your-image>    (INFO = still hashing, keep waiting)
       <- OKAY means the device re-read the partition and its own hash matches your image
   reboot
   ```

   A GPL reference client is `pyamlboot`'s `adnl.py`; note its `do_adnl_burn` starts at the boot
   ROM (it re-downloads the bootloader from the package). From the u-boot stage, which is where
   `reboot update` leaves you, the ROM and BL2 stages are skipped and the flow above is all there
   is.
6. Watch the serial after the reboot. On success the kernel log appears on the console — a unit
   that was silently restarting now prints. Verify the restored partition from Android when it
   comes up.

## What burn mode can and cannot do (measured)

- Writes are **not lock-gated**: `oem mwrite <size> normal store <partition>` performs no unlock
  check, and an 8 MiB `/odm` write + on-device SHA1 verify completed on a fully locked unit.
- Content verification still applies: the boot image is authenticated against the PRODUCTION
  certificate on every boot, and SELinux policy is parsed at boot — you can write anything, but
  a `boot` or policy whose contents are invalid still won't boot. Restore known-good images and
  compare sha256 after writing.
- `misc` (BCB) and the idme store are untouched unless you explicitly list them.

## Tool caveats (measured 2026-12-01)

- Burning Tool **v3.2.0 (community repack) stalls at "Connect 0%"** with this firmware: it probes
  `has-slot:` which the burn server answers `unknown variable`, and the device identifies the
  protocol as **major 6** (the ≥SC2 branch of its `identify` handler), which older tools reject.
  Use the current official tool, or script the short flow above.
- `fastboot.exe` can talk to the gadget (same `OKAY`/`FAIL` framing via the WinUSB GUID the
  Amlogic inf installs) — useful for `getvar:serialno` to confirm identity, `getvar:identify` to
  see the stage, and `reboot`. It cannot write, because this server implements no
  `download:`/`flash:` commands.
- Hardware-key alternatives, for completeness: holding Volume Down through a boot-loop pass parks
  the unit in fastboot, but a locked fastboot cannot flash `odm` — it offers only
  `getvar`/`reboot`/`oem flags`/`flash unlock|otucert|otucode`. And mute + Volume Down queues a
  factory reset (`bcb wipe_data`) and takes you to a recovery that never binds USB on a user
  build. The serial console path above is what actually recovers the unit.

## Entering burn mode from a live OS (measured, 2026-12-02)

`adb reboot update` on a running device brings up the same u-boot DNL gadget
(`VID_1B8E&PID_C004`) in ~10 s — the console path above is only needed when Android
does not boot. Two presentation facts: Windows may show the gadget with FriendlyName
`android_winusb` (trust the InstanceId), and at the screen a static Amazon logo means
u-boot stage while the Echo logo means Android is booting. Note `reboot update` queues
a persistent boot reason: until a burn clears it (include a zeroed-`misc` item, exactly
1 MiB, in the cfg), the unit re-parks at DNL instead of booting.
