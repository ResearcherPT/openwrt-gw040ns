# Flashing

This page describes the layout and the safety rules.  Flashing is
destructive; do not treat any command here as automatic.

## Rules

1. **Keep a full NAND backup** (`/dev/mtd0` through the last partition,
   plus `reservearea`) somewhere private before writing anything.  Never
   commit or publish a backup.
2. **Never write** `mtd0` (vendor U-Boot), `reservearea` (factory RF/GPON
   calibration), or the trailing 16 MiB BMT pool
   (`0x07000000-0x08000000`).
3. **Only write the inactive slot.**  Writing the running slot's kernel or
   rootfs cuts the session; writing the active slot's overlay wipes config.
4. **Confirm before flashing.**  A wrong offset or length overwrites live
   data; nothing in this repository can undo it.
5. Keep the vendor U-Boot and its `bootmode=openwrt` environment.  The A/B
   dispatcher and `bootselect` are what make the fallback slot work.

## Determine the active slot

```sh
cat /proc/cmdline        # g040_slot=a or root=/dev/mtdblock3 -> slot A
cat /proc/mtd            # labels and sizes
fw_printenv bootmode bootselect owrt_slot_a owrt_slot_b owrt_klen 2>/dev/null
```

`bootselect` is `mtd1` at `0x00080000`; `AAAA` selects slot A, `BBBB`
selects slot B.  On the reference unit slot A is active and both slots
hold the minimal Option B image.

## Option B maps

See [`booting.md`](booting.md) for the full tables.  Summary:

| Slot | Kernel | Rootfs |
|---|---|---|
| A | `mtd2` @ `0x000c0000`, 4.25 MiB | `mtd3` @ `0x00500000`, 8.25 MiB |
| B | `mtd4` @ `0x00d40000`, 4.25 MiB | `mtd5` @ `0x01180000`, 8.25 MiB |

The shared `mtd6` UBI holds the per-slot overlayfs (`slot_a`, `slot_b`) and
the config vault.  The vendor bootselect and bootloader are outside both
slots.

## Upgrading via the running system

* A combined sysupgrade image carries a kernel FIT and a SquashFS rootfs;
  the platform upgrade path verifies the FIT and writes the **inactive**
  slot, then flips `bootselect` and reboots.  The Option B rootfs built by
  `scripts/build-ab-images.py` installs `/usr/sbin/g040ns-upgrade` (source
  at `openwrt/optional-configs/ab-layout/rootfs-files/usr/sbin/g040ns-upgrade`)
  for status, config backup, image check, slot flash, switch, rollback, and
  per-slot overlay reset/copy.  The UART/stock-migration deployment helper
  is not shipped; flash from the running OpenWrt system or a controlled
  recovery environment.
* Before switching slots, confirm the target kernel and rootfs FITs
  validate and fit their budgets (`0x440000` kernel, `0x840000` rootfs).
* Keep user configuration private.  Back it up with `sysupgrade -b` (or
  the helper's `backup-config`) to a local file with mode `0600`; do not
  leave it on a public share.

## Installer / first install

The installer/ramboot image uses the legacy single-slot map: `kernel` is
16 MiB at `0x000c0000`, followed by 92 MiB `ubi` and 1 MiB `xpon-cfg`.
The installer FIT is around 13 MiB and only fits that 16 MiB partition.
`scripts/build-ab-images.py` creates both the FIT and the 16 MiB padded
copy from the tree's `initramfs-kernel.bin` and the Option B DTB.
After migration, the board uses the Option B map above; the installer
partition names no longer exist.

`firstboot` behaviour on the installed system:

* On a normal boot, `/overlay` is the slot's overlayfs directory in the
  shared UBI volume.
* Running `firstboot` (or `firstboot -y`) touches `/overlay/.reset_overlay`
  and tells you the overlay will be wiped on the next reboot.  The init
  script sees the marker, deletes `upper`/`work` and rebuilds a clean
  overlay; the SquashFS root stays intact.
* A failed UBI mount or overlayfs mount falls back to a tmpfs root so the
  board still boots (configuration is then RAM-only).

## Recovery to stock

The full pre-change NAND backup is the recovery source.  Restoring it
requires writing `mtd0` and the factory partitions back from a trusted
host, with the board in a state where that is possible.  Do not attempt a
partial restore from memory, and never erase the BMT pool.  Keep the full
backup off the router and out of git.

If an experimental image fails to boot:

1. Let the vendor dispatcher try the other slot (the A/B failover path).
2. If both fail, restore the full NAND backup.
3. Do not overwrite `mtd0` or `reservearea` to "fix" a boot loop.
