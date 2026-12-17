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

## Private EEPROM and BOB

The board DTS includes:

```
mediatek,eeprom-data = /incbin/("en7523-vnpt-g040-ns-mt7916-eeprom.bin");
```

and the xPON node carries the CRC32C of the 225-byte EN7571 BOB.  Neither
per-device blob belongs in git:

* `en7523-vnpt-g040-ns-mt7916-eeprom.bin` is 4 KiB with the unit's MAC
  addresses programmed at offsets `0x004` and `0x00A`.
* `g040ns-en7571-bob.bin` is the per-unit BOSA calibration; `airoha_xpon`
  refuses to proceed if its size is not 225 bytes or its CRC32C does not
  match `airoha,bob-crc32c`.

The NPU firmware blobs `en7523_npu_data.bin` and `en7523_npu_rv32.bin`
are loaded by the xPON datapath.  They are the same on every GW040-NS
and ship with the overlay package at
`openwrt/overlay/package/firmware/airoha-en7523-npu-firmware/files/`.

The EEPROM can be extracted from your own unit's stock rootfs at
`/usr/etc/Wireless/RT2860AP_AC/RT30xxEEPROM.bin` and programmed with the
unit's MACs and matching DTS MACs.  The BOB comes from the unit's factory
calibration; compute its CRC32C and put that value in the DTS.

## DTS placeholders

`openwrt/overlay/target/linux/airoha/dts/en7523-vnpt-g040-ns.dts` ships
locally administered placeholder MACs:

```
&gdm1 { local-mac-address = [02 00 00 00 00 01]; };
&gdm2 { local-mac-address = [02 00 00 00 00 02]; };
```

and `airoha,bob-crc32c = <0x00000000>;`.  Replace all three with your
unit's values before building an image that should run on hardware.  The
`scripts/apply-overlay.sh` overlay step copies the DTS as-is; it does not
individualize it.

## Known caveat

A peer's Wi-Fi credentials, BSSID inventories and survey results are
private.  Do not paste scan dumps or station lists into issues or commits.
