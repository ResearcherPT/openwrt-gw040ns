# Option B dual-slot layout

This directory carries the Option B (A/B) SPI-NAND map and a ready-to-edit
board DTS variant.  It matches the live reference unit.

## Files

| File | Purpose |
|---|---|
| `en7523-vnpt-g040-ns-ab-nand.dtsi` | Option B partition table |
| `en7523-vnpt-g040-ns-ab.dts` | board DTS including the Option B table |
| `rootfs-files/lib/preinit/80_mount_root` | per-slot UBIFS overlayfs preinit and config restore |
| `rootfs-files/etc/init.d/done` | final boot hook for overlay/sysupgrade cleanup |
| `rootfs-files/sbin/firstboot` | per-slot overlay factory reset |
| `rootfs-files/lib/upgrade/keep.d/g040ns-xpon` | xPON identity/config preserved across sysupgrade |
| `rootfs-files/lib/upgrade/platform.sh` | sysupgrade hook calling `g040ns-upgrade` |
| `rootfs-files/usr/sbin/g040ns-upgrade` | A/B slot flasher, status, config backup, switch/rollback |

## Partition table

| mtd | Offset | Size | Label | Use |
|---|---|---|---|---|
| `mtd0` | `0x00000000` | 512 KiB | `bootloader` | vendor U-Boot, read-only |
| `mtd1` | `0x00080000` | 256 KiB | `bootselect` | `AAAA` / `BBBB` slot selector |
| `mtd2` | `0x000c0000` | 4.25 MiB | `kernel_a` | slot A FIT |
| `mtd3` | `0x00500000` | 8.25 MiB | `rootfs_a` | slot A SquashFS |
| `mtd4` | `0x00d40000` | 4.25 MiB | `kernel_b` | slot B FIT |
| `mtd5` | `0x01180000` | 8.25 MiB | `rootfs_b` | slot B SquashFS |
| `mtd6` | `0x019c0000` | 84 MiB | `ubi` | shared UBIFS (`slot_a`, `slot_b`, config vault) |
| `mtd7` | `0x06dc0000` | 2.25 MiB | `reservearea` | factory RF/GPON calibration, read-only |

The top 16 MiB of the 128 MiB device (`0x07000000-0x08000000`) is the
Airoha BMT pool and is never addressed by Linux.

## Using the variant

The default overlay keeps `en7523-vnpt-g040-ns.dts` and
`en7523-vnpt-g040-ns-nand.dtsi` as the installer/single-slot map
(16 MiB `kernel`, 92 MiB `ubi`, 1 MiB `xpon-cfg`).  The installed system
uses the dual-slot map above.

To build the dual-slot images, copy the variant into the tree, set the
unit's real MACs and `airoha,bob-crc32c` in the copied DTS, and run the
builder after `scripts/build-firmware.sh`:

```sh
cp openwrt/optional-configs/ab-layout/en7523-vnpt-g040-ns-ab-nand.dtsi \
   /path/to/openwrt/target/linux/airoha/dts/
cp openwrt/optional-configs/ab-layout/en7523-vnpt-g040-ns-ab.dts \
   /path/to/openwrt/target/linux/airoha/dts/
# edit /path/to/openwrt/target/linux/airoha/dts/en7523-vnpt-g040-ns-ab.dts
./scripts/build-ab-images.py /path/to/openwrt
```

The builder compiles the DTB, extracts the pure kernel FIT from the tree's
combined sysupgrade, repacks the SquashFS with `rootfs-files/` plus your
225-byte BOB from `.g040ns-private/g040ns-en7571-bob.bin`, and writes the
kernel, rootfs, combined sysupgrade and 16 MiB installer images into
`dist/ab/`.  It enforces the per-slot budgets (`0x440000` kernel and
`0x840000` rootfs).

## U-Boot environment on the reference unit

```
bootmode=openwrt
owrt_slot_a=0x000c0000
owrt_slot_b=0x00d40000
owrt_klen=0x00440000
owrt_sel_off=0x00080000
```

`bootselect` is `AAAA` for slot A and `BBBB` for slot B.  The vendor
`g040_dispatch` tries the selected slot and falls back to the other if the
FIT fails validation.  Never replace `mtd0`; it contains the vendor DDR,
SPI-NAND/BMT and image-load logic.

## Flashing safety

`scripts/build-ab-images.py` only builds local images; it does not flash.
The UART/stock-migration deployment script is intentionally not shipped.
Follow [`docs/flashing.md`](../../../docs/flashing.md) and the built-in
`g040ns-upgrade` helper's output: write only the **inactive** slot and
verify readback before switching `bootselect`.

Do not flash the ~13 MiB installer FIT into `kernel_a` or `kernel_b`.
Do not mix the single-slot installer map with the dual-slot boot flow.
