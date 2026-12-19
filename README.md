# openwrt-gw040ns

> [!CAUTION]
> ### NEARLY STABLE BUILD, DO NOT USE FOR LONG-TIME REPLACEMENT, FOR NOW.<br>
> **We still have so much thing to implement, for example: xPON or GPON aswell.<br>
> Updates gotta pushed more often to fix new found bugs and some enhancements...<br>
> So if you really want to update daily while using our stuff, feel free to use.<br>
> <br>
> Thanks for reading.<br>
> \<BussyBakks, aka Fkrystal or Krusion\>**

OpenWrt board support for the **VNPT iGate GW040-NS** GPON ONU
(Airoha **EN7523**, 2x Cortex-A53, 512 MB RAM, 128 MiB SPI-NAND,
MT7916 + MT7915 Wi-Fi 6, 4x GbE).

This repository carries the board overlay, the edits to tracked OpenWrt
files (as a patch series), the clean-room xPON packages, the generic
EN7523 NPU firmware, host-side helpers, and the documentation for
building and flashing an image.  It does **not** carry the OpenWrt
source tree or per-device calibration blobs.

## Status

| Area | State |
|---|---|
| Ethernet (4x GbE via MT7530) | works |
| Wi-Fi (MT7916 + MT7915 HIF2) | works; 2.4/5 GHz AP, WPA2/WPA3 mixed |
| Persistent install | works; Option B A/B slots, vendor U-Boot preserved |
| LED contract | works; power / Internet / PON / LOS / LAN / WLAN mapped |
| GPON driver, QDMA, OMCI | builds and probes; live fibre activation not yet proven |
| Tor, AdGuard Home, statistics | optional packages, verified on the reference unit |

This is a board port, not a finished vendor replacement.  Compile success
and driver probe are not proof of optical or Internet service; the live
PON activation remains gated on a fibre window and the LOS LED has not been
exercised without fibre.

The unit no longer exposes UART.  Work is done over SSH only.  The vendor
U-Boot (`mtd0`), its `g040_dispatch` logic and the factory block
(`reservearea`) are preserved; the stock firmware remains recoverable from
a full NAND backup.

## Repository layout

```
.
├── .github/workflows/build.yml   CI build + GitHub release of the images
├── docs/                         board notes and operational guides
├── scripts/
│   ├── pin.env                   pinned OpenWrt revision and slot budgets
│   ├── feeds.conf                pinned feed revisions
│   ├── apply-overlay.sh          apply patches + overlay to a source tree
│   ├── build-firmware.sh         configure, build and print the artifacts
│   ├── build-ab-images.py        repack build output into Option B A/B images
│   └── packages.append           optional package selection reference
├── openwrt/
│   ├── patches/                  edits to tracked OpenWrt files (0001-0004)
│   ├── overlay/                  new files copied into the source tree
│   │   ├── target/linux/airoha/  board DTS, base-files, kernel patches
│   │   └── package/              mt76 LED patches, xPON packages
│   └── optional-configs/
│       ├── config-nand-persist   NAND kernel-config reference
│       ├── g040ns-initramfs.config
│       └── ab-layout/            Option B dual-slot DTS and map
└── tools/                        host-side build/flash/probe helpers
```

Per-unit calibration is **not** a build input.  The board DTS reads the
MT7916 EEPROM from `reservearea` (`mediatek,mtd-eeprom`), the EN7571 BOB
from a `bob` nvmem cell, and all MACs from the unit's U-Boot `ethaddr`
environment in `bootloader`.  One image therefore works on every
GW040-NS; no private blob is needed to build.  See
[`docs/wifi.md`](docs/wifi.md) and [`docs/pon.md`](docs/pon.md).

The generic EN7523 NPU firmware (`en7523_npu_data.bin`,
`en7523_npu_rv32.bin`) is the same for every GW040-NS and ships with the
overlay package under
`openwrt/overlay/package/firmware/airoha-en7523-npu-firmware/files/`.

## Building

```sh
. ./scripts/pin.env
git init owrt
git -C owrt remote add origin "$OPENWRT_MIRROR"
git -C owrt fetch --depth 1 origin "$OPENWRT_COMMIT"
git -C owrt checkout FETCH_HEAD
cp scripts/feeds.conf owrt/feeds.conf
(cd owrt && ./scripts/feeds update -a && ./scripts/feeds install -a)
./scripts/apply-overlay.sh owrt
./scripts/build-firmware.sh owrt
```

The device profile `vnpt_g040_ns` is selected automatically.  To produce
the Option B dual-slot kernel, SquashFS rootfs, combined sysupgrade and
16 MiB installer images, copy the Option B DTS pair into the tree and run:

```sh
cp openwrt/optional-configs/ab-layout/en7523-vnpt-g040-ns-ab*.{dts,dtsi} \
   owrt/target/linux/airoha/dts/
./scripts/build-ab-images.py owrt
```

No per-unit values are edited.  See [`docs/building.md`](docs/building.md) for feeds,
the NAND partition maps, and the Option B slot budgets (4.25 MiB kernel +
8.25 MiB rootfs per slot, 84 MiB shared UBI).

The GitHub Actions workflow in `.github/workflows/build.yml` runs the same
flow and publishes the A/B images as a GitHub release on every push to
`universal-build`.  It needs no per-device secrets; see [`docs/ci.md`](docs/ci.md)
for the release layout and privacy notes.

## Flashing

Read [`docs/flashing.md`](docs/flashing.md) first.  In short:

* Keep a full NAND backup; never write `mtd0`, `reservearea` or the BMT
  pool.
* Only write the **inactive** slot.
* Flashing requires an explicit confirmation; a wrong offset overwrites
  live data.
* The installer FIT uses the 16 MiB legacy kernel partition; the installed
  system uses the 4.25 MiB A/B slots.  Do not mix them.

## Documentation

* [`docs/README.md`](docs/README.md) — index
* [`docs/hardware.md`](docs/hardware.md) — SoC, flash, radios, buttons
* [`docs/booting.md`](docs/booting.md) — vendor U-Boot, bootselect, A/B flow
* [`docs/building.md`](docs/building.md) — pin, feeds, overlay, budgets
* [`docs/flashing.md`](docs/flashing.md) — slots, sysupgrade, firstboot, recovery
* [`docs/leds.md`](docs/leds.md) — front-panel LED contract
* [`docs/wifi.md`](docs/wifi.md) — MT7916/MT7915 patches and runtime provisioning
* [`docs/pon.md`](docs/pon.md) — xPON, QDMA, OMCI and optical safety
* [`docs/services.md`](docs/services.md) — Tor guard, AdGuard Home, statistics
* [`docs/ci.md`](docs/ci.md) — GitHub Actions build/release workflow and privacy

## License

GPL-2.0.  See [`LICENSE`](LICENSE).
