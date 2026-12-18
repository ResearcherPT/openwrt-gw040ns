# GitHub Actions build and release

`.github/workflows/build.yml` builds the board support on every push to
`universal-build` (and on manual `workflow_dispatch`) and publishes the resulting
Option B images as a GitHub release.

## What the workflow does

1. Fetches the pinned OpenWrt commit from the GitHub mirror in
   `scripts/pin.env`:

   ```
   OPENWRT_MIRROR=https://github.com/ResearcherPT/openwrt-airoha-gw040ns.git
   OPENWRT_COMMIT=3608baec563527029f5ee51d4034b2cb38725f15
   ```

   The original `sirherobrine23.com.br` branch no longer advertises this
   SHA, and the third-party GitHub mirror only has it as an unreachable
   commit.  Our own `openwrt-airoha-gw040ns` repo keeps the full history
   on branch `pinned-3608bae`, whose tip is exactly this SHA, so
   `git fetch --depth 1 origin <sha>` stays reproducible.  Set a repository
   variable `OPENWRT_MIRROR` to override it if needed.

2. Applies `openwrt/patches/` and `openwrt/overlay/` with
   `scripts/apply-overlay.sh` (including the committed generic NPU
   firmware), copies the Option B DTS pair into the tree and writes the
   small build tree `.config`.

3. Runs `scripts/build-firmware.sh` and `scripts/build-ab-images.py`.
   **No per-device secret is required.**

4. Creates a release tagged `build-<12-char commit hash>`:
   * **title**: the commit subject;
   * **body**: the commit name plus the changelog from the previous
     release's commit to the new commit (`old_sha -> new_sha`), listing
     every commit in that range;
   * **assets**: the A/B kernel FIT, SquashFS rootfs, combined sysupgrade,
     installer FIT, 16 MiB padded installer, Option B DTB, and
     `SHA256SUMS.txt`.

Re-running the workflow for the same commit updates the existing release
and overwrites its assets.  Pushing a new commit creates the next release.

## Per-device data

There are no repository secrets.  BOB, MT7916 EEPROM and all MAC addresses
are read from the **target unit's own** `bootloader` and `reservearea`
partitions at runtime:

| Data | Source | DT binding |
|---|---|---|
| GDM1 / GDM2 MAC | U-Boot `ethaddr` at `0x7c000` in `bootloader` | `nvmem-cells = <&ethaddr 0>` / `<&ethaddr 1>` |
| MT7916 2.4/5 GHz MAC | same `ethaddr`, indexes 2 and 3 | `band@0` / `band@1` cells |
| MT7916 EEPROM | `reservearea` offset `0x4c000` | `mediatek,mtd-eeprom = <&reservearea 0x4c000>` |
| EN7571 BOB (225 B) | `reservearea` offset `0x140477` | `nvmem-cells = <&bob>` on `&xpon` |

The generic EN7523 NPU firmware (`en7523_npu_data.bin`,
`en7523_npu_rv32.bin`) is the same for every GW040-NS and is committed
under
`openwrt/overlay/package/firmware/airoha-en7523-npu-firmware/files/`.

## Privacy note

Release assets are built from public source only.  They contain no BOB,
no EEPROM and no per-unit MAC value.  The repository can therefore be
public: no per-device calibration or identity material is a build input
or a release asset.  Keep private dumps, credentials and per-unit data
outside the repository regardless.

## Build environment

The workflow installs the OpenWrt host prerequisites plus `dtc`,
`squashfs-tools` and `python3-pyelftools`, caches `owrt/dl` and
`owrt/.ccache`, and runs on `ubuntu-latest` with a 360-minute job timeout.
