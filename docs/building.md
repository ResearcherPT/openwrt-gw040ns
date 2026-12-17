# Building

## Prerequisites

* Linux host with the usual OpenWrt build dependencies.
* `git`, `rsync`, `patch`, and a C toolchain.
* The two per-device blobs in `.g040ns-private/` (see [`wifi.md`](wifi.md)
  and [`pon.md`](pon.md)); the generic NPU firmware is already in the
  overlay package.
* The board DTS placeholders replaced before building a hardware image:
  * `local-mac-address` in `&gdm1` and `&gdm2`
  * `airoha,bob-crc32c` (CRC32C of the 225-byte BOB)

## 1. Clone the pinned source tree

`scripts/pin.env` records the revision this overlay is developed against:

```
OPENWRT_MIRROR=https://github.com/Sirherobrine23/openwrt.git
OPENWRT_COMMIT=3608baec563527029f5ee51d4034b2cb38725f15   # 2026-07-11, kernel 6.18
```

The original upstream branch no longer advertises that pinned SHA (its web
frontend is behind Anubis and the old branch was rewritten), but the GitHub
mirror still serves the commit by SHA.  Fetch just that commit into `owrt/`
(ignored by git in this repository):

```sh
. ./scripts/pin.env
git init owrt
git -C owrt remote add origin "$OPENWRT_MIRROR"
git -C owrt fetch --depth 1 origin "$OPENWRT_COMMIT"
git -C owrt checkout FETCH_HEAD
```

A drifted tree fails `git apply --check` instead of silently producing an
image with half the board support.

## 2. Pin the feeds

`scripts/feeds.conf` records the feed revisions tested with this tree.
Copy it into the tree before updating:

```sh
cp scripts/feeds.conf owrt/feeds.conf
(cd owrt && ./scripts/feeds update -a && ./scripts/feeds install -a)
```

## 3. Apply the board support

```sh
./scripts/apply-overlay.sh owrt
```

The script:

1. applies `openwrt/patches/0001`-`0004` to tracked files
   (`en7523.mk`, `02_network`, `init`, `99-enable-hw-offload`);
2. copies `openwrt/overlay/.` into the tree (board DTS, DTSI, kernel
   patches, base-files, mt76 patches, xPON packages, generic NPU firmware);
3. checks the kernel and userspace `airoha_xpon_uapi.h` are byte-identical;
4. stages the two per-device blobs (BOB and EEPROM) with mode `0600` and
   adds `/.g040ns-private/` to `.git/info/exclude`.

## 4. Configure and build

```sh
./scripts/build-firmware.sh owrt
```

The wrapper selects `CONFIG_TARGET_airoha_en7523_DEVICE_vnpt_g040_ns=y`,
runs `make defconfig`, verifies the symbol survived, then runs
`make -j$(nproc) world`.

Typical artifacts in `owrt/bin/targets/airoha/en7523/`:

| Artifact | Size on the reference tree | Notes |
|---|---|---|
| `openwrt-airoha-en7523-vnpt_g040_ns-initramfs-kernel.bin` | ~11 MiB | installer / RAM-boot FIT |
| `openwrt-airoha-en7523-vnpt_g040_ns-squashfs-sysupgrade.bin` | ~12 MiB | combined sysupgrade image |
| `openwrt-airoha-en7523-vnpt_g040_ns.manifest` | small | package list |

## 5. Build the Option B dual-slot images

The standard image is the installer/combined sysupgrade.  To repack it into
the files the A/B dispatcher boots, put the per-device Option B DTS in the
tree and run the A/B builder:

```sh
cp openwrt/optional-configs/ab-layout/en7523-vnpt-g040-ns-ab-nand.dtsi \
   owrt/target/linux/airoha/dts/
cp openwrt/optional-configs/ab-layout/en7523-vnpt-g040-ns-ab.dts \
   owrt/target/linux/airoha/dts/
# edit the copied DTS: real MACs + airoha,bob-crc32c for this unit
./scripts/build-ab-images.py owrt
```

The builder writes into `dist/ab/` by default:

* `openwrt-airoha-en7523-vnpt_g040_ns-ab-kernel.itb` — pure kernel FIT;
* `openwrt-airoha-en7523-vnpt_g040_ns-ab-rootfs.squashfs` — SquashFS with
  the A/B preinit overlayfs, per-slot `firstboot`, upgrade hook,
  `g040ns-upgrade` and the unit's BOB;
* `openwrt-airoha-en7523-vnpt_g040_ns-ab-squashfs-sysupgrade.bin` —
  combined kernel + rootfs for sysupgrade;
* `openwrt-airoha-en7523-vnpt_g040_ns-ab-installer-initramfs.itb` and
  `openwrt-airoha-en7523-vnpt_g040_ns-ab-installer-kernel16m.bin` — RAM-only
  installer FIT and its 16 MiB padded copy.

The per-slot budgets are enforced by the builder and by `g040ns-upgrade`:

| Item | Budget |
|---|---|
| kernel slot | `0x00440000` = 4.25 MiB |
| rootfs slot | `0x00840000` = 8.25 MiB |
| UBI | 84 MiB shared |
| reservearea | 2.25 MiB, read-only |

The reference kernel FIT is about 4.0 MiB and the SquashFS rootfs about
7.2 MiB.  The 13 MiB installer FIT is larger than a kernel slot on purpose:
it is flashed to the legacy 16 MiB `kernel` partition (see
[`flashing.md`](flashing.md)) and must never be written into `kernel_a` or
`kernel_b`.  The Option B DTS, map and rootfs files live under
`openwrt/optional-configs/ab-layout/`.

## Optional package selection

The device profile builds a minimal image: base system, LuCI over mbedtls,
Wi-Fi, PPPoE, the clean-room xPON stack and LED helpers.  Tor, AdGuard
Home, statistics/collectd and diagnostics are deliberately not baked in.
`scripts/packages.append` lists them commented out for reference; install
them later with `apk` on the running system, or append the lines you want
to the build `.config`.

`openwrt/optional-configs/config-nand-persist` is a reference for the NAND
kernel symbols; all of them are already `=y` in the base
`config-6.18` target config and should not be copied into the device
`.config`.

## Notes

* The reference build tree has the profile's `en7523.mk` fragment appended
  cleanly; the overlay patch adds it to the pristine file.
* `en7523-g040ns.mk` is the profile fragment that patch 0001 inserts.
* If you change tracked-file edits, regenerate the patch from a clean
  checkout with `git diff` so context lines stay exact.
* Do not run `make clean` or reset a tree carrying local work unless you
  have confirmed the change is in the overlay source.
