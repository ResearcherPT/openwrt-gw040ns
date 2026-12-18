#!/usr/bin/env bash
#
# Apply this repository's board support onto a pinned OpenWrt source tree.
#
#   ./scripts/apply-overlay.sh /path/to/openwrt
#
# The tree must be checked out at the revision recorded in scripts/pin.env.
# Patch files are applied with `git apply`, so a drifted tree fails loudly
# instead of quietly producing a broken image.
#
# What it does:
#   1. applies openwrt/patches/*.patch   (edits to existing upstream files)
#   2. copies  openwrt/overlay/.         (new files: board DTS, kernel patches,
#                                         mt76 patches, base-files, xPON packages)
#   3. verifies the kernel/userspace UAPI headers are identical
#   4. verifies the generic NPU firmware files travel with the overlay
#   5. verifies that no per-device BOB/EEPROM blobs are required
#
# It does not fetch feeds, configure, or build.  See docs/building.md.

set -euo pipefail

TREE=${1:-}
if [ -z "$TREE" ] || [ ! -d "$TREE" ]; then
    echo "usage: $0 /path/to/openwrt" >&2
    exit 2
fi
TREE=$(cd "$TREE" && pwd)
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=pin.env
. "$ROOT/scripts/pin.env"

die() { echo "error: $*" >&2; exit 1; }

[ -d "$TREE/.git" ] || die "$TREE is not a git checkout"
[ -f "$TREE/target/linux/airoha/image/en7523.mk" ] || die "not an airoha/en7523 tree"
command -v rsync >/dev/null || die "rsync is required"

head=$(git -C "$TREE" rev-parse HEAD)
if [ "$head" != "$OPENWRT_COMMIT" ]; then
    echo "warning: HEAD $head does not match pinned $OPENWRT_COMMIT" >&2
    echo "warning: patches may fail to apply; see docs/building.md" >&2
fi

apply_patch() {
    local patch=$1 marker=$2 file=$3
    if grep -q "$marker" "$TREE/$file" 2>/dev/null; then
        echo "[=] already applied: $(basename "$patch")"
        return 0
    fi
    git -C "$TREE" apply --check "$patch" \
        || die "cannot apply $(basename "$patch"); tree has drifted"
    git -C "$TREE" apply "$patch"
    echo "[+] $(basename "$patch")"
}

apply_patch "$ROOT/openwrt/patches/0001-target-airoha-en7523-add-vnpt-g040-ns-device.patch" \
    "vnpt_g040_ns" "target/linux/airoha/image/en7523.mk"
apply_patch "$ROOT/openwrt/patches/0002-target-airoha-en7523-network-add-g040-ns.patch" \
    "vnpt,g040-ns" "target/linux/airoha/en7523/base-files/etc/board.d/02_network"
apply_patch "$ROOT/openwrt/patches/0003-generic-init-ubi-overlayfs-persist.patch" \
    "GW040-NS persistent UBIFS" "target/linux/generic/other-files/init"
apply_patch "$ROOT/openwrt/patches/0004-en7523-uci-defaults-enable-hw-offload.patch" \
    "vnpt,g040-ns" "target/linux/airoha/en7523/base-files/etc/uci-defaults/99-enable-hw-offload"

NPU_DIR="$ROOT/openwrt/overlay/package/firmware/airoha-en7523-npu-firmware/files"
for f in en7523_npu_data.bin en7523_npu_rv32.bin; do
    [ -s "$NPU_DIR/$f" ] || die "missing generic NPU firmware: $NPU_DIR/$f"
done

rsync -a "$ROOT/openwrt/overlay/." "$TREE/"
echo "[+] overlay copied"

cmp -s \
    "$ROOT/openwrt/overlay/package/network/vnpt-xpon/airoha-xpon/src/airoha_xpon_uapi.h" \
    "$ROOT/openwrt/overlay/package/network/vnpt-xpon/xpond/src/airoha_xpon_uapi.h" \
    || die "kernel/userspace airoha_xpon_uapi.h differ"
echo "[+] UAPI headers match"

# Universal builds derive BOB, MT7916 EEPROM and MACs from the target's own
# bootloader/reservearea partitions at runtime.  No private blob is staged.
if [ -e "$ROOT/.g040ns-private" ] || [ -e "$TREE/.g040ns-private" ]; then
    echo "warning: private asset directory present but not used by this build" >&2
fi

echo
echo "Board support applied to $TREE"
echo "Reference configs: $ROOT/openwrt/optional-configs/"
echo "Next: $ROOT/scripts/build-firmware.sh $TREE"
