# Wi-Fi (MT7916 + MT7915 HIF2)

## Radios

* MT7916 on PCIe domain 1 (`14c3:7906`).
* MT7915 HIF2 endpoint on PCIe domain 0 (`14c3:790a`); `mt7915e`
  discovers the HIF2 endpoint itself.
* Both radios are supported by `kmod-mt7915e` plus
  `kmod-mt7916-firmware`; the device profile also selects `wpad-mbedtls`,
  `wireless-regdb`, `iwinfo` and `hostapd-utils`.

The device profile keeps the radios disabled until first-boot
configuration.  `base-files/etc/uci-defaults/25-g040ns-wifi`:

* creates `OpenWrt-G040NS` if no wireless config exists;
* generates a per-boot random WPA key and writes it, mode `0600`, to
  `/etc/g040ns-wifi-default` in RAM for the administrator to read once;
* sets country `VN`, HE40 on 2.4 GHz and HE80 on 5 GHz;
* configures WPA2/WPA3 mixed (`sae-mixed`) with 802.11w mandatory.

A persisted `/etc/config/wireless` restored from the overlay overrides
these first-boot defaults.

## mt76 LED patches

`openwrt/overlay/package/kernel/mt76/patches/` carries six patches
(007-012):

| Patch | Purpose |
|---|---|
| `007-mt76-use-ccflags-y-for-led-config.patch` | keep the LED config option in `ccflags-y` |
| `008-mt76-mt7915-reapply-led-mux-after-start.patch` | reapply the LED mux after firmware start |
| `009-mt76-mt7915-keep-led-mux-applied.patch` | keep the mux applied across resets |
| `010-mt76-mt7915-recognize-7906-for-led-mux.patch` | recognise MT7916 (`7906`) in the LED mux path |
| `011-mt76-keep-tpt-led-solid-when-idle.patch` | keep the throughput LED solid when idle |
| `012-mt76-faster-tpt-blink-at-high-throughput.patch` | faster blink at high throughput |

The userspace helper `g040ns-wlan-led` mirrors the blink table from patch
012.  See [`leds.md`](leds.md) for the LED contract.

## Runtime EEPROM and MAC provisioning

No per-device blob is a build input.  The board DTS reads the calibration
and addresses from the unit's own flash:

```
mediatek,mtd-eeprom = <&reservearea 0x4c000>;
```

`mt76` reads 4096 bytes from that offset of the read-only `reservearea`
partition.  The MAC addresses come from the vendor U-Boot environment at
`0x7c000` inside the `bootloader` partition, exported as indexed
`u-boot,env` cells:

* GDM1 uses `ethaddr[0]` and GDM2 uses `ethaddr[1]`;
* MT7916 `band@0` (2.4 GHz) uses `ethaddr[2]` and `band@1` (5 GHz) uses
  `ethaddr[3]`.

`ethaddr[0]`/`ethaddr[1]` are already used by GDM1/GDM2; using the next two
indexes keeps all five interfaces unique and matches the reference build's
per-unit EEPROM staging.  Indexing is performed by the kernel
`u_boot_env_read_post_process_ethaddr()` helper, so no MAC value appears
in the image or in the DTS.

The NPU firmware blobs `en7523_npu_data.bin` and `en7523_npu_rv32.bin`
are loaded by the xPON datapath.  They are the same on every GW040-NS
and ship with the overlay package at
`openwrt/overlay/package/firmware/airoha-en7523-npu-firmware/files/`.

## Known caveat

A peer's Wi-Fi credentials, BSSID inventories and survey results are
private.  Do not paste scan dumps or station lists into issues or commits.
