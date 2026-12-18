#!/usr/bin/env bash
#
# Configure and build a GW040-NS image from a prepared OpenWrt tree.
#
#   ./scripts/build-firmware.sh /path/to/openwrt
#
# Run scripts/apply-overlay.sh first.  This wrapper selects the
# vnpt_g040_ns device profile, runs defconfig, builds, and prints the
# artifacts together with the Option B slot budgets.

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

cd "$TREE"
grep -q "vnpt_g040_ns" target/linux/airoha/image/en7523.mk 2>/dev/null \
    || die "run scripts/apply-overlay.sh $TREE first"

if [ ! -f .config ]; then
    cat > .config <<EOF
CONFIG_KERNEL_BUILD_USER="${BUILD_USERNAME}"
CONFIG_KERNEL_BUILD_DOMAIN="${BUILD_HOSTNAME}"
CONFIG_TARGET_${TARGET}=y
CONFIG_TARGET_${TARGET}_${SUBTARGET}=y
CONFIG_TARGET_${TARGET}_${SUBTARGET}_DEVICE_${DEVICE_PROFILE}=y
EOF
fi

make defconfig
grep -qx "CONFIG_TARGET_${TARGET}_${SUBTARGET}_DEVICE_${DEVICE_PROFILE}=y" .config \
    || die "defconfig dropped ${DEVICE_PROFILE}; check target/linux/airoha/image/en7523.mk"

make -j"${JOBS:-$(nproc)}" world

BIN="$TREE/$TARGET_BIN"
echo
echo "Artifacts in $BIN:"
ls -lh "$BIN"/*.bin "$BIN"/*.manifest 2>/dev/null || true

initramfs=$(find "$BIN" -maxdepth 1 -name '*initramfs-kernel.bin' | head -n 1)
if [ -n "$initramfs" ]; then
    size=$(stat -c%s "$initramfs")
    printf 'installer FIT: %s bytes (%s MiB)\n' "$size" "$((size / 1024 / 1024))"
    if [ "$size" -gt $((16 * 1024 * 1024)) ]; then
        echo "warning: installer FIT exceeds the 16 MiB legacy kernel partition" >&2
    fi
fi

cat <<EOF

Option B per-slot budgets:
  kernel: $KERNEL_SLOT_BYTES bytes ($((KERNEL_SLOT_BYTES / 1024 / 1024)) MiB)
  rootfs: $ROOTFS_SLOT_BYTES bytes ($((ROOTFS_SLOT_BYTES / 1024 / 1024)) MiB)
  UBI:    84 MiB shared

The standard build produces a combined sysupgrade image.  The split A/B
images and the installer FIT are described in
openwrt/optional-configs/ab-layout/README.md.  Do not flash a 13 MiB
installer FIT into a 4.25 MiB kernel_a slot.
EOF
