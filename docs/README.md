# Documentation index

| File | Covers |
|---|---|
| [`hardware.md`](hardware.md) | SoC, RAM, SPI-NAND, radios, switch, buttons |
| [`booting.md`](booting.md) | vendor U-Boot, `bootselect`, `g040_dispatch`, A/B boot flow |
| [`building.md`](building.md) | pinned revisions, feeds, applying the overlay, build, slot budgets |
| [`flashing.md`](flashing.md) | partition maps, sysupgrade, `firstboot`, stock recovery |
| [`leds.md`](leds.md) | front-panel LED mapping and triggers |
| [`wifi.md`](wifi.md) | MT7916/MT7915, mt76 LED patches, runtime EEPROM/MAC provisioning |
| [`pon.md`](pon.md) | clean-room xPON stack, QDMA endpoint, OMCI, optical safety |
| [`services.md`](services.md) | Tor guard, AdGuard Home port 53, dnsmasq 5354, statistics |
| [`ci.md`](ci.md) | GitHub Actions build/release workflow and privacy notes |

## Conventions used in this repository

* `mtdN` numbering and labels follow the **Option B** map in
  `openwrt/optional-configs/ab-layout/en7523-vnpt-g040-ns-ab-nand.dtsi`
  unless a section explicitly talks about the installer map.
* Per-device material is never committed: BOB/EEPROM blobs, full NAND
  backups, stock firmware dumps, credentials and extracted configuration
  stay in `.g040ns-private/` or outside the repository.  The generic
  EN7523 NPU firmware is committed with its overlay package.
* The board DTS contains no per-device value.  MACs, MT7916 EEPROM and
  EN7571 BOB are read from the target's own `bootloader` and `reservearea`
  partitions at runtime, so one image serves every unit.
* Paths starting with `openwrt/` are relative to this repository.  Paths
  inside the OpenWrt tree are written in full, e.g.
  `target/linux/airoha/image/en7523.mk`.
