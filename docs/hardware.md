# Hardware

## Summary

| Item | Detail |
|---|---|
| SoC | Airoha EN7523 (2x Cortex-A53, AArch32) |
| RAM | 512 MB at `0x80000000` |
| Flash | 128 MiB SPI-NAND (SNFI/spi-nand controller) |
| Usable flash | 112 MiB; the top 16 MiB (`0x07000000-0x08000000`) is the Airoha BMT pool |
| Switch | MT7530, 4x GbE LAN (`lan1`-`lan4`) |
| Wi-Fi | MT7916 on PCIe domain 1 (`14c3:7906`), MT7915 HIF2 endpoint on domain 0 (`14c3:790a`) |
| Optical | GPON BOSA with EN7571 laser driver, I2C address `0x70` |
| Console | UART not exposed on the current unit; use SSH |

The vendor firmware's `/proc/cmdline` and `/proc/tc3162/led_def` were used to
identify flash, LED and button wiring.  The DTS is derived from the running
stock system, not from the vendor 1 GiB FDT.

## SPI-NAND

The board uses the Airoha SNFI controller.  Partitions are fixed in the
device tree; the BMT (bad-block translation) table is mandatory for logical
offsets to match the stock flash.  The controller and translation options
are already `=y` in the target kernel config; `config-nand-persist` records
the reference symbols.

Two maps are used at different stages:

* **Installer / RAM-boot map** — `en7523-vnpt-g040-ns-nand.dtsi`:
  512 KiB bootloader, 256 KiB romfile, a 16 MiB `kernel` partition for the
  installer FIT, 92 MiB UBI and a 1 MiB `xpon-cfg` partition.
* **Option B dual-slot map** — `openwrt/optional-configs/ab-layout/`:
  bootloader, `bootselect`, `kernel_a`, `rootfs_a`, `kernel_b`,
  `rootfs_b`, an 84 MiB shared UBI and the read-only 2.25 MiB
  `reservearea`.

The live reference unit runs the Option B map.  See
[`booting.md`](booting.md) and [`flashing.md`](flashing.md).

## Memory map notes

* ATF and NPU/QDMA reserved regions sit in the upper half of the first 256
  MB block; see the reserved-memory nodes in the DTS.
* The xPON driver needs the 225-byte BOB calibration and the GPON BOSA
  registers; the optical path is gated by `BEN`, the active-high TX-disable
  GPIO (GPIO16) and the EN7571 DCL.
* The QDMA TX ring 6 was found not to transmit reliably on this board.  A
  local nftables rule (`20-g040ns-txq6-fix.nft`) moves priority-6 packets
  back to queue 0, which also keeps wired SSH working (dropbear sets
  `SO_PRIORITY=TC_PRIO_INTERACTIVE=6` on its listening socket).

## Buttons and LEDs

* Buttons: reset (GPIO0), WPS (GPIO11), Wi-Fi (GPIO26), all active-low.
* LEDs: see [`leds.md`](leds.md).

## Thermal

With the statistics package set installed, `thermal_zone0` reported about
75 C on the CPU and the MT7915 PHY sensors about 67 C under load.  RRD
files are kept in `/tmp/rrd` so graphing does not wear the flash; they are
cleared on reboot.
