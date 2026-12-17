# Booting

## Vendor U-Boot is preserved

`mtd0` (`bootloader`, 512 KiB) is the vendor U-Boot.  It is verified and
must not be replaced.  Its `g040_dispatch` logic selects a slot from
`bootselect` (`mtd1`, 256 KiB) and loads the FIT from that slot.  The
board keeps `bootmode=openwrt` in the U-Boot environment.

Environment values on the reference unit:

| Variable | Value |
|---|---|
| `bootmode` | `openwrt` |
| `owrt_slot_a` | `0x000c0000` |
| `owrt_slot_b` | `0x00d40000` |
| `owrt_klen` | `0x00440000` (4.25 MiB) |
| `owrt_sel_off` | `0x00080000` |
| `bootselect` | `AAAA` (slot A active) |

The helper snippets set on the unit:

* `g040_try_a` reads kernel A, validates it with `iminfo`, then boots it
  with the slot A arguments.
* `g040_try_b` does the same for kernel B.
* The dispatcher tries the preferred slot and falls back to the other if
  the FIT does not validate.

## Option B dual-slot layout

| mtd | Offset | Size | Label | Use |
|---|---|---|---|---|
| `mtd0` | `0x00000000` | 512 KiB | `bootloader` | vendor U-Boot, read-only |
| `mtd1` | `0x00080000` | 256 KiB | `bootselect` | `AAAA` / `BBBB` slot selector |
| `mtd2` | `0x000c0000` | 4.25 MiB | `kernel_a` | slot A pure non-initramfs FIT |
| `mtd3` | `0x00500000` | 8.25 MiB | `rootfs_a` | slot A SquashFS |
| `mtd4` | `0x00d40000` | 4.25 MiB | `kernel_b` | slot B pure non-initramfs FIT |
| `mtd5` | `0x01180000` | 8.25 MiB | `rootfs_b` | slot B SquashFS |
| `mtd6` | `0x019c0000` | 84 MiB | `ubi` | shared UBIFS with `slot_a`, `slot_b`, config vault |
| `mtd7` | `0x06dc0000` | 2.25 MiB | `reservearea` | factory RF / GPON calibration, read-only |

The boot command line identifies the booted slot, for example:

```
console=ttyS0,115200 earlycon root=/dev/mtdblock3 rootfstype=squashfs rootwait g040_slot=a
```

Slot A is active on the reference unit.  Both slots contain the minimal
Option B image; packages installed later (Tor, AdGuard Home, statistics)
exist only in the slot A overlay.

## Installer / RAM-boot map

`en7523-vnpt-g040-ns-nand.dtsi` keeps the single-slot map used by the
installer image:

| mtd | Offset | Size | Label |
|---|---|---|---|
| `mtd0` | `0x00000000` | 512 KiB | `bootloader` |
| `mtd1` | `0x00080000` | 256 KiB | `romfile` |
| `mtd2` | `0x000c0000` | 16 MiB | `kernel` |
| `mtd3` | `0x010c0000` | 92 MiB | `ubi` |
| `mtd4` | `0x06cc0000` | 1 MiB | `xpon-cfg` |
| `mtd5` | `0x06dc0000` | 2.25 MiB | `reservearea` |

This map exists because the installer FIT (~13 MiB) does not fit in a
4.25 MiB `kernel_a` slot.  The init script in
`patches/0003-generic-init-ubi-overlayfs-persist.patch` mounts the shared
UBI volume and builds an overlayfs root; if UBI or overlayfs fails it falls
back to a tmpfs root, so the board still boots.

Do not flash an installer FIT into `kernel_a`.  Do not flash a 4.25 MiB
Option B kernel into the legacy 16 MiB `kernel` partition and expect the
A/B dispatcher to use it.

## Serial console

The current unit has no UART access.  All work is over SSH to the LAN
address after boot.  Keep the vendor U-Boot intact; if an image fails to
boot, use the slot fallback or restore from a full NAND backup.
