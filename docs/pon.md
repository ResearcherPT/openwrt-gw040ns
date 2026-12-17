# GPON / xPON

## Status

The clean-room xPON control plane builds, loads and probes on the board.  The
QDMA endpoint and OMCI paths are compiled into the kernel.  Live optical
activation has **not** been proven: it remains gated on a fibre window, and
the LOS LED cannot be exercised without fibre.  Compile success and driver
probe are not proof of OLT registration or Internet service.

## Packages

All five packages live under
`openwrt/overlay/package/network/vnpt-xpon/`:

| Package | Contents |
|---|---|
| `airoha-xpon` | kernel module `airoha_xpon.ko`; PON MAC, PHY, QDMA and Generic Netlink control plane |
| `airoha-xpon-calibration` | installs the per-unit EN7571 BOB as `/lib/firmware/airoha/g040ns-en7571-bob.bin`, mode `0600` |
| `xpond` | OMCI engine, MIB/schema, inventory, service plan, `xponctl`, `xpon-doctor`, `xpon-supervisor` |
| `xpon-wan` | WAN adapter that turns committed OMCI services into netifd interfaces (IPoE, PPPoE, static, bridge) |
| `xpon-config` | persistence helper (`xpon-config`, `xpon-config-store`) for identity and WAN config |

The device profile includes all of them.  `xpond/src/airoha_xpon_uapi.h` and
`airoha-xpon/src/airoha_xpon_uapi.h` must stay byte-identical;
`scripts/apply-overlay.sh` verifies this.

## Kernel patches

* `patches-6.18/998-airoha-cpufreq-honor-disabled-domain.patch` makes the
  cpufreq driver respect a disabled performance domain, so the board DTS can
  keep the runtime CPU PLL disabled.
* `patches-6.18/999-airoha-en7523-xpon-qdma-endpoint.patch` adds the xPON
  QDMA endpoint hook.  The OMCI descriptor uses `msg0.bit8` in both the
  driver and this patch.
* The board DTS keeps `&pon0` disabled and gives the `xpon` node the EN7571
  laser phandle, the active-high TX-disable GPIO (GPIO16) and
  `airoha,bob-crc32c`.

QDMA TX ring 6 is known not to transmit reliably; the nftables rule
`20-g040ns-txq6-fix.nft` moves priority-6 packets to queue 0.  This is why
wired SSH works even though dropbear marks its listening socket priority 6.

## Per-unit BOB and NPU firmware

`airoha_xpon` refuses to proceed without the 225-byte BOB at
`/lib/firmware/airoha/g040ns-en7571-bob.bin`, and checks that its CRC32C
matches the `airoha,bob-crc32c` property in the DTS.  The BOB is
per-device and stays in `.g040ns-private/`:

* `g040ns-en7571-bob.bin`

The two NPU firmware blobs (`en7523_npu_data.bin`, `en7523_npu_rv32.bin`)
are loaded by the datapath, are the same on every GW040-NS, and ship with
the overlay package under
`openwrt/overlay/package/firmware/airoha-en7523-npu-firmware/files/`.

The DTS in this repository ships `airoha,bob-crc32c = <0x00000000>;` as a
placeholder.  Set it to your unit's value before building.

## Optical safety

* Never write to the BOSA or laser registers from userspace.  The only
  supported I2C use is read-only probing with `i2cdetect -y -r 0` for the
  EN7571 at address `0x70`.
* The driver keeps TX gated with `BEN`, the active-high TX-disable GPIO16
  and the EN7571 DCL; do not bypass these in the DTS.
* `xpon-config` defaults to `backend 'none'` (RAM only) and
  `autostart_optical '0'`.  Persisting to NAND or arming automatic optical
  start requires an explicit administrator decision after verifying the
  partition mapping and optical behaviour.
* `xpond` defaults to `enabled '0'` and `optical_enable '0'`, and
  `xpon-wan` defaults to `enabled '0'` with `service_id 'auto'`.  These are
  fail-closed defaults; OMCI cannot enable a service or replace PPP
  credentials by itself.

## Live activation gate

Before any live activation:

1. Confirm the fibre window and physical connection.
2. Verify `/proc/mtd`, the partition offsets, the BMT mapping and the
   bootselect/slot state.
3. Supply the unit's identity via the local `xpon-provision` flow; never
   commit GPON serial numbers, PLOAM passwords or LOID.
4. Start with the optical output disabled, verify driver probe and OMCI
   channel state, then enable TX only as a deliberate step.
5. Watch LOS, O5 state and `xpon-doctor` output.
