# GitHub Actions build and release

`.github/workflows/build.yml` builds the board support on every push to
`master` (and on manual `workflow_dispatch`) and publishes the resulting
Option B images as a GitHub release.

## What the workflow does

1. Decodes the two per-device blobs (BOB and EEPROM) from repository
   secrets into `.g040ns-private/` (never committed, never uploaded as a
   source asset).
2. Fetches the pinned OpenWrt commit from the GitHub mirror in
   `scripts/pin.env`:

   ```
   OPENWRT_MIRROR=https://github.com/Sirherobrine23/openwrt.git
   OPENWRT_COMMIT=3608baec563527029f5ee51d4034b2cb38725f15
   ```

   The original `sirherobrine23.com.br` branch no longer advertises this
   SHA; the GitHub mirror still serves it via `git fetch --depth 1 origin
   <sha>`.  Set a repository variable `OPENWRT_MIRROR` to override the
   mirror if needed.

3. Applies `openwrt/patches/` and `openwrt/overlay/` with
   `scripts/apply-overlay.sh` (including the committed generic NPU
   firmware), copies the Option B DTS pair into the tree, replaces the
   placeholder MACs from secrets, and computes/inserts `airoha,bob-crc32c`
   from the decoded BOB.
4. Runs `scripts/build-firmware.sh` and `scripts/build-ab-images.py`.
5. Creates a release tagged `build-<12-char commit hash>`:
   * **title**: the commit subject;
   * **body**: the commit name plus the changelog from the previous
     release's commit to the new commit (`old_sha -> new_sha`), listing
     every commit in that range;
   * **assets**: the A/B kernel FIT, SquashFS rootfs, combined sysupgrade,
     installer FIT, 16 MiB padded installer, Option B DTB, and
     `SHA256SUMS.txt`.

Re-running the workflow for the same commit updates the existing release
and overwrites its assets.  Pushing a new commit creates the next release.

## Required repository secrets

Add these under **Settings -> Secrets and variables -> Actions -> New
repository secret**.  They are read only by the workflow and are not
printed in logs.

| Secret | Format | Content |
|---|---|---|
| `G040NS_BOB_B64` | base64 | 225-byte EN7571 BOSA calibration (`g040ns-en7571-bob.bin`) |
| `G040NS_EEPROM_B64` | base64 | 4 KiB MT7916 EEPROM (`en7523-vnpt-g040-ns-mt7916-eeprom.bin`) |
| `G040NS_MAC_GDM1` | text | unit's GDM1 MAC, e.g. `aa:bb:cc:dd:ee:ff` |
| `G040NS_MAC_GDM2` | text | unit's GDM2 MAC, e.g. `aa:bb:cc:dd:ee:ff` |

The generic EN7523 NPU firmware (`en7523_npu_data.bin`,
`en7523_npu_rv32.bin`) is the same for every GW040-NS and is committed
under
`openwrt/overlay/package/firmware/airoha-en7523-npu-firmware/files/`, so
it needs no secret.

The workflow derives the BOB CRC32C itself, so no separate CRC secret is
needed.  If any secret is missing or malformed, the workflow fails in the
**Validate per-device secrets** step before fetching or building.

Generate the base64 values locally without pasting them into chat, logs,
or committed files:

```sh
base64 -w0 .g040ns-private/g040ns-en7571-bob.bin
base64 -w0 .g040ns-private/en7523-vnpt-g040-ns-mt7916-eeprom.bin
```

## Privacy note

Release assets contain the unit's BOB, EEPROM-derived images and MAC
addresses embedded in the firmware.  Keep the GitHub repository **private**
while those per-device secrets are configured and used; making it public
would publish the unit's calibration material in the release assets.

## Build environment

The workflow installs the OpenWrt host prerequisites plus `dtc`,
`squashfs-tools` and `python3-pyelftools`, caches `owrt/dl` and
`owrt/.ccache`, and runs on `ubuntu-latest` with a 360-minute job timeout.
