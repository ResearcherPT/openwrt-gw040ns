#!/usr/bin/env python3
"""Build the Option B dual-slot A/B images for the VNPT GW040-NS.

The regular OpenWrt build produces a combined sysupgrade image with the
installer DT B.  This helper repacks that build output into the images the
vendor U-Boot A/B dispatcher boots:

  * openwrt-airoha-en7523-vnpt_g040_ns-ab-kernel.itb
      pure non-initramfs FIT, 4.25 MiB budget (kernel_a / kernel_b)
  * openwrt-airoha-en7523-vnpt_g040_ns-ab-rootfs.squashfs
      SquashFS containing the per-slot overlayfs preinit, firstboot,
      platform upgrade hook, g040ns-upgrade and the unit's 225-byte BOB,
      8.25 MiB budget (rootfs_a / rootfs_b)
  * openwrt-airoha-en7523-vnpt_g040_ns-ab-squashfs-sysupgrade.bin
      combined kernel FIT + SquashFS for sysupgrade / g040ns-upgrade
  * openwrt-airoha-en7523-vnpt_g040_ns-ab-installer-initramfs.itb and
      openwrt-airoha-en7523-vnpt_g040_ns-ab-installer-kernel16m.bin
      RAM-only installer FIT and its 16 MiB padded legacy-partition copy

It reads only local build artifacts and the private BOB.  It never talks to
the router and never writes flash; see docs/flashing.md for the flashing
rules and slot-budget checks.

Prerequisites on the host: python3, dtc, cpp, unsquashfs, mksquashfs, sh.
"""

from __future__ import annotations

import argparse
import hashlib
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from g040ns_pack import Fdt  # noqa: E402

KERNEL_SLOT_MAX = 0x00440000      # 4.25 MiB
ROOTFS_SLOT_MAX = 0x00840000      # 8.25 MiB
INSTALLER_MAX = 0x01000000        # 16 MiB legacy kernel partition
BOB_SIZE = 225
DEFAULT_BOB_OFFSET = 0x140477     # reservearea offset of the EN7571 BOB

AB_ROOTFS_FILES = ROOT / "openwrt" / "optional-configs" / "ab-layout" / "rootfs-files"
AB_LAYOUT_DIR = ROOT / "openwrt" / "optional-configs" / "ab-layout"


def die(message: str) -> None:
    raise SystemExit(f"error: {message}")


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if (crc & 1) else (crc >> 1)
    return crc ^ 0xFFFFFFFF


def sha1_cells(data: bytes) -> str:
    words = struct.unpack(">5I", hashlib.sha1(data).digest())
    return " ".join(f"0x{w:08x}" for w in words)


def build_fit_blob(
    work: Path, kernel_lzma: bytes, dtb_bytes: bytes, timestamp: int
) -> bytes:
    """Compile a kernel + DTB FIT using dtc as the FIT image compiler."""
    k_tmp = work / "_tmp_fit_kernel.lzma"
    d_tmp = work / "_tmp_fit_fdt.dtb"
    its_tmp = work / "_tmp_fit.its"
    itb_tmp = work / "_tmp_fit.itb"
    k_tmp.write_bytes(kernel_lzma)
    d_tmp.write_bytes(dtb_bytes)
    k_crc = zlib.crc32(kernel_lzma) & 0xFFFFFFFF
    d_crc = zlib.crc32(dtb_bytes) & 0xFFFFFFFF
    its = f"""/dts-v1/;
/ {{
\ttimestamp = <0x{timestamp:08x}>;
\tdescription = "ARM OpenWrt FIT (Flattened Image Tree)";
\t#address-cells = <1>;

\timages {{
\t\tkernel-1 {{
\t\t\tdescription = "ARM OpenWrt Linux";
\t\t\tdata = /incbin/("{k_tmp.as_posix()}");
\t\t\ttype = "kernel";
\t\t\tarch = "arm";
\t\t\tos = "linux";
\t\t\tcompression = "lzma";
\t\t\tload = <0x80208000>;
\t\t\tentry = <0x80208000>;
\t\t\thash-1 {{
\t\t\t\tvalue = <0x{k_crc:08x}>;
\t\t\t\talgo = "crc32";
\t\t\t}};
\t\t\thash-2 {{
\t\t\t\tvalue = <{sha1_cells(kernel_lzma)}>;
\t\t\t\talgo = "sha1";
\t\t\t}};
\t\t}};
\t\tfdt-1 {{
\t\t\tdescription = "ARM OpenWrt vnpt_g040_ns device tree blob";
\t\t\tdata = /incbin/("{d_tmp.as_posix()}");
\t\t\ttype = "flat_dt";
\t\t\tarch = "arm";
\t\t\tcompression = "none";
\t\t\thash-1 {{
\t\t\t\tvalue = <0x{d_crc:08x}>;
\t\t\t\talgo = "crc32";
\t\t\t}};
\t\t\thash-2 {{
\t\t\t\tvalue = <{sha1_cells(dtb_bytes)}>;
\t\t\t\talgo = "sha1";
\t\t\t}};
\t\t}};
\t}};

\tconfigurations {{
\t\tdefault = "config-1";
\t\tconfig-1 {{
\t\t\tdescription = "OpenWrt vnpt_g040_ns";
\t\t\tkernel = "kernel-1";
\t\t\tfdt = "fdt-1";
\t\t}};
\t}};
}};
"""
    its_tmp.write_text(its, encoding="utf-8")
    subprocess.run(
        ["dtc", "-I", "dts", "-O", "dtb", "-o", str(itb_tmp), str(its_tmp)],
        check=True,
    )
    blob = itb_tmp.read_bytes()
    for p in (k_tmp, d_tmp, its_tmp, itb_tmp):
        p.unlink(missing_ok=True)
    return blob


def verify_fit_integrity(itb_path: Path, max_bytes: int, expected_vmlinux: bytes) -> None:
    raw = itb_path.read_bytes()
    if len(raw) > max_bytes:
        die(
            f"{itb_path.name} ({len(raw)} B) exceeds budget {max_bytes} B "
            f"({max_bytes / 1024 / 1024:.2f} MiB)"
        )
    fdt = Fdt(raw)
    if fdt.total_size != len(raw):
        die(f"{itb_path.name}: FIT total_size does not match file length")
    k_data = fdt.prop("/images/kernel-1", "data")
    d_data = fdt.prop("/images/fdt-1", "data")
    if fdt.prop("/images/kernel-1/hash-1", "value") != struct.pack(
        ">I", zlib.crc32(k_data) & 0xFFFFFFFF
    ):
        die(f"{itb_path.name}: kernel CRC32 mismatch")
    if fdt.prop("/images/kernel-1/hash-2", "value") != hashlib.sha1(k_data).digest():
        die(f"{itb_path.name}: kernel SHA-1 mismatch")
    if fdt.prop("/images/fdt-1/hash-1", "value") != struct.pack(
        ">I", zlib.crc32(d_data) & 0xFFFFFFFF
    ):
        die(f"{itb_path.name}: DTB CRC32 mismatch")
    if fdt.prop("/images/fdt-1/hash-2", "value") != hashlib.sha1(d_data).digest():
        die(f"{itb_path.name}: DTB SHA-1 mismatch")
    if lzma.decompress(k_data) != expected_vmlinux:
        die(f"{itb_path.name}: decompressed kernel does not match source kernel")


def kernel_build_dir(tree: Path) -> Path | None:
    for candidate in sorted(
        tree.glob("build_dir/target-*/linux-airoha_en7523/linux-*"), reverse=True
    ):
        if (candidate / "scripts/dtc/dtc").is_file():
            return candidate
    return None


def compile_dtb(tree: Path, dts: Path, out_dtb: Path, work: Path) -> bytes:
    if not dts.is_file():
        die(
            f"Option B device tree not found: {dts}\n"
            f"Copy {AB_LAYOUT_DIR}/en7523-vnpt-g040-ns-ab*.{'{dts,dtsi}'} into "
            f"{tree}/target/linux/airoha/dts/ and set your unit's MACs and "
            "airoha,bob-crc32c there first."
        )
    kdir = kernel_build_dir(tree)
    dtc = (kdir / "scripts/dtc/dtc") if kdir else None
    if dtc is None or not dtc.is_file():
        dtc = Path(shutil.which("dtc") or "")
        if not dtc.is_file():
            die("dtc not found; build the tree once or install the device-tree-compiler package")

    include_dirs = [dts.parent, tree / "target/linux/airoha/dts"]
    if kdir:
        include_dirs += [
            kdir / "include",
            kdir / "scripts/dtc/include-prefixes",
            kdir / "arch/arm/boot/dts",
        ]
    else:
        include_dirs += [tree / "include", tree / "target/linux/airoha/files/include"]

    pre = work / (dts.stem + ".pre.dts")
    cpp_cmd = [
        "cpp", "-nostdinc", "-D__DTS__", "-undef", "-x", "assembler-with-cpp",
        "-I", str(include_dirs[0]),
    ]
    for inc in include_dirs[1:]:
        if inc.exists():
            cpp_cmd += ["-I", str(inc)]
    cpp_cmd += [str(dts), "-o", str(pre)]
    subprocess.run(cpp_cmd, check=True)

    dtc_cmd = [str(dtc), "-I", "dts", "-O", "dtb", "-o", str(out_dtb)]
    for inc in include_dirs:
        if inc.exists():
            dtc_cmd += ["-i", str(inc)]
    dtc_cmd.append(str(pre))
    proc = subprocess.run(dtc_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        die(f"dtc failed to compile {dts}")
    dtb = out_dtb.read_bytes()
    if b"kernel_a\x00" not in dtb or b"rootfs_b\x00" not in dtb:
        die(f"{dts} does not contain the Option B kernel_a/rootfs_b partitions")
    return dtb


def load_bob(args: argparse.Namespace, tree: Path) -> bytes:
    if args.bob:
        bob = Path(args.bob).read_bytes()
    elif args.reservearea:
        res = Path(args.reservearea).read_bytes()
        off = args.bob_offset
        if off + BOB_SIZE > len(res):
            die(f"BOB offset 0x{off:x} + {BOB_SIZE} exceeds {args.reservearea}")
        bob = res[off : off + BOB_SIZE]
    else:
        default = ROOT / ".g040ns-private" / "g040ns-en7571-bob.bin"
        if default.is_file():
            bob = default.read_bytes()
        else:
            die(
                "no EN7571 BOB found; provide --bob PATH, --reservearea PATH, "
                f"or place the 225-byte blob at {default}"
            )
    if len(bob) != BOB_SIZE:
        die(f"EN7571 BOB must be exactly {BOB_SIZE} bytes, got {len(bob)}")
    return bob


def check_bob_crc_in_dts(dts: Path, bob: bytes) -> None:
    text = dts.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"airoha,bob-crc32c\s*=\s*<0x([0-9a-fA-F]+)>", text)
    if not m:
        print(
            f"warning: {dts} has no airoha,bob-crc32c property; ensure your DTB "
            "sets the BOB CRC32C before booting xPON",
            file=sys.stderr,
        )
        return
    expected = int(m.group(1), 16)
    actual = crc32c(bob)
    if expected == 0:
        die(
            f"{dts}: airoha,bob-crc32c is still the placeholder 0x00000000; "
            "set it to your unit's BOB CRC32C before building"
        )
    if expected != actual:
        die(
            f"{dts}: airoha,bob-crc32c does not match the supplied BOB; "
            "update the DTS with this unit's CRC32C"
        )
    print(f"[+] BOB CRC32C matches {dts.name}")


def find_one(pattern: str, tree: Path, explicit: str | None, what: str) -> Path:
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            die(f"{what} not found: {p}")
        return p
    matches = sorted(tree.glob(pattern))
    if not matches:
        if what == "initramfs image":
            return None  # optional
        die(f"no {what} found matching {tree}/{pattern}; run scripts/build-firmware.sh first")
    return matches[-1]


def patch_wifi_defaults(root: Path) -> None:
    wifi_def = root / "etc/uci-defaults/25-g040ns-wifi"
    if not wifi_def.is_file():
        return
    text = wifi_def.read_text(encoding="utf-8")
    guard = (
        '[ "$(board_name)" = "vnpt,g040-ns" ] || exit 0\n'
        'if [ -s /etc/config/wireless ] && grep -q "option key" /etc/config/wireless 2>/dev/null; then\n'
        "\texit 0\n"
        "fi"
    )
    if 'grep -q "option key"' in text:
        return
    marker = '[ "$(board_name)" = "vnpt,g040-ns" ] || exit 0'
    if marker not in text:
        die("25-g040ns-wifi is missing its board guard; unexpected base-files version")
    text = text.replace(marker, guard, 1)
    wifi_def.write_text(text, encoding="utf-8")
    os.chmod(wifi_def, 0o755)
    subprocess.run(["sh", "-n", str(wifi_def)], check=True)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Build VNPT GW040-NS Option B dual-slot A/B images",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("tree", nargs="?", default="openwrt", help="prepared OpenWrt build tree")
    ap.add_argument("--out", help="output directory (default: dist/ab)")
    ap.add_argument("--dts", help="per-device Option B DTS in the build tree")
    ap.add_argument("--dtb", help="prebuilt Option B DTB (skips dtc compile)")
    ap.add_argument("--bob", help="225-byte EN7571 BOB blob")
    ap.add_argument("--reservearea", help="mtd reservearea image to extract the BOB from")
    ap.add_argument("--bob-offset", type=lambda s: int(s, 0), default=DEFAULT_BOB_OFFSET)
    ap.add_argument("--sysupgrade", help="combined OpenWrt sysupgrade image")
    ap.add_argument("--initramfs", help="OpenWrt initramfs FIT for the installer")
    ap.add_argument("--skip-installer", action="store_true", help="do not build the RAM installer")
    ap.add_argument("--keep-work", action="store_true", help="keep the extracted rootfs work dir")
    args = ap.parse_args()

    tree = Path(args.tree).resolve()
    if not (tree / "target/linux/airoha/image/en7523.mk").is_file():
        die(f"{tree} is not an airoha/en7523 OpenWrt tree")
    for tool in ("dtc", "cpp", "unsquashfs", "mksquashfs", "sh"):
        if not shutil.which(tool):
            die(f"required host tool not found: {tool}")

    out_dir = Path(args.out).resolve() if args.out else ROOT / "dist" / "ab"
    out_dir.mkdir(parents=True, exist_ok=True)

    dts = Path(args.dts).resolve() if args.dts else (
        tree / "target/linux/airoha/dts/en7523-vnpt-g040-ns-ab.dts"
    )
    sysupgrade = find_one(
        "bin/targets/airoha/en7523/*vnpt_g040_ns-squashfs-sysupgrade.bin",
        tree, args.sysupgrade, "sysupgrade image",
    )
    initramfs = None
    if not args.skip_installer:
        initramfs = find_one(
            "bin/targets/airoha/en7523/*vnpt_g040_ns-initramfs-kernel.bin",
            tree, args.initramfs, "initramfs image",
        )

    bob = load_bob(args, tree)
    if args.dtb:
        dtb_path = Path(args.dtb).resolve()
        dtb_bytes = dtb_path.read_bytes()
        if b"kernel_a\x00" not in dtb_bytes or b"rootfs_b\x00" not in dtb_bytes:
            die(f"{dtb_path} does not contain the Option B kernel_a/rootfs_b partitions")
    else:
        if not args.dtb:
            check_bob_crc_in_dts(dts, bob)

    work = Path(tempfile.mkdtemp(prefix="g040ns-ab-", dir=str(out_dir)))
    try:
        if not args.dtb:
            dtb_bytes = compile_dtb(tree, dts, out_dir / "en7523-vnpt-g040-ns-ab.dtb", work)
            print(f"[+] Compiled Option B DTB ({len(dtb_bytes)} B)")

        # 1. Kernel FIT from the combined sysupgrade's pure kernel-1 payload
        sysup_raw = sysupgrade.read_bytes()
        sq_off = sysup_raw.find(b"hsqs", 0x400000)
        if sq_off <= 0 or sq_off % 0x1000 != 0:
            die(f"no 4 KiB-aligned SquashFS magic after offset 0x400000 in {sysupgrade}")
        deadc0de = sysup_raw.find(b"\xde\xad\xc0\xde", sq_off)
        if deadc0de <= sq_off:
            die(f"no OpenWrt metadata trailer marker after SquashFS in {sysupgrade}")
        up_fdt = Fdt(sysup_raw[:sq_off])
        pure_kernel_lzma = up_fdt.prop("/images/kernel-1", "data")
        pure_vmlinux = lzma.decompress(pure_kernel_lzma)
        kernel_fit = build_fit_blob(work, pure_kernel_lzma, dtb_bytes, int(time.time()))
        kernel_path = out_dir / "openwrt-airoha-en7523-vnpt_g040_ns-ab-kernel.itb"
        kernel_path.write_bytes(kernel_fit)
        verify_fit_integrity(kernel_path, KERNEL_SLOT_MAX, pure_vmlinux)
        print(
            f"[+] Built & verified kernel FIT: {kernel_path.name} "
            f"({len(kernel_fit)} B, budget {KERNEL_SLOT_MAX} B) "
            f"sha256={hashlib.sha256(kernel_fit).hexdigest()}"
        )

        # 2. Rootfs SquashFS with A/B overlayfs preinit and upgrade tooling
        up_sqsh = work / "upstream-rootfs.sqsh"
        up_sqsh.write_bytes(sysup_raw[sq_off:deadc0de])
        rdir = work / "rootfs"
        proc = subprocess.run(
            ["unsquashfs", "-no-xattrs", "-d", str(rdir), str(up_sqsh)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        if not (rdir / "bin/busybox").is_file():
            sys.stderr.write(proc.stderr)
            die(f"unsquashfs failed on {up_sqsh}")

        bob_dst = rdir / "lib/firmware/airoha/g040ns-en7571-bob.bin"
        bob_dst.parent.mkdir(parents=True, exist_ok=True)
        bob_dst.write_bytes(bob)
        os.chmod(bob_dst, 0o600)

        for src in sorted(AB_ROOTFS_FILES.rglob("*")):
            if not src.is_file():
                continue
            rel = src.relative_to(AB_ROOTFS_FILES)
            dst = rdir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            shutil.copymode(src, dst)

        patch_wifi_defaults(rdir)

        for rel in (
            "lib/preinit/80_mount_root",
            "etc/init.d/done",
            "sbin/firstboot",
            "lib/upgrade/platform.sh",
            "usr/sbin/g040ns-upgrade",
        ):
            subprocess.run(["sh", "-n", str(rdir / rel)], check=True)

        pseudo = work / "pseudo-devices.txt"
        pseudo.write_text("dev/console c 600 0 0 5 1\n", encoding="utf-8")
        rootfs_path = out_dir / "openwrt-airoha-en7523-vnpt_g040_ns-ab-rootfs.squashfs"
        subprocess.run(
            [
                "mksquashfs", str(rdir), str(rootfs_path),
                "-noappend", "-all-root", "-pf", str(pseudo),
                "-comp", "xz", "-b", "262144", "-Xbcj", "arm",
                "-Xdict-size", "262144", "-no-exports", "-no-xattrs", "-nopad",
            ],
            check=True, stdout=subprocess.DEVNULL,
        )
        sqsh_raw = rootfs_path.read_bytes()
        if len(sqsh_raw) % 4096:
            sqsh_raw += b"\x00" * (4096 - len(sqsh_raw) % 4096)
            rootfs_path.write_bytes(sqsh_raw)
        if sqsh_raw[:4] != b"hsqs":
            die("built rootfs does not start with SquashFS magic")
        if len(sqsh_raw) > ROOTFS_SLOT_MAX:
            die(
                f"rootfs ({len(sqsh_raw)} B) exceeds 8.25 MiB slot budget "
                f"({ROOTFS_SLOT_MAX} B)"
            )
        ls_out = subprocess.check_output(
            ["unsquashfs", "-lls", str(rootfs_path)], text=True
        )
        if "dev/console" not in ls_out or "usr/sbin/g040ns-upgrade" not in ls_out:
            die("built rootfs is missing dev/console or usr/sbin/g040ns-upgrade")
        if "g040ns-en7571-bob.bin" not in ls_out:
            die("built rootfs is missing the EN7571 BOB")
        print(
            f"[+] Built & verified rootfs SquashFS: {rootfs_path.name} "
            f"({len(sqsh_raw)} B, budget {ROOTFS_SLOT_MAX} B) "
            f"sha256={hashlib.sha256(sqsh_raw).hexdigest()}"
        )

        # 3. Combined sysupgrade image (kernel FIT padded to 128 KiB + SquashFS + trailer)
        pad_128k = ((len(kernel_fit) + 0x1FFFF) // 0x20000) * 0x20000
        trailer = sysup_raw[deadc0de:]
        combined = kernel_fit.ljust(pad_128k, b"\x00") + sqsh_raw + trailer
        sysup_path = out_dir / "openwrt-airoha-en7523-vnpt_g040_ns-ab-squashfs-sysupgrade.bin"
        sysup_path.write_bytes(combined)
        print(
            f"[+] Built combined A/B sysupgrade: {sysup_path.name} "
            f"({len(combined)} B) sha256={hashlib.sha256(combined).hexdigest()}"
        )

        # 4. RAM-only installer FIT using the initramfs kernel payload + A/B DTB
        if args.skip_installer:
            print("[=] Skipping RAM installer (--skip-installer)")
        elif initramfs is None or not initramfs.is_file():
            print("[=] No initramfs-kernel.bin in the tree; skipping RAM installer")
        else:
            inst_fdt = Fdt(initramfs.read_bytes())
            inst_kernel_lzma = inst_fdt.prop("/images/kernel-1", "data")
            inst_vmlinux = lzma.decompress(inst_kernel_lzma)
            inst_fit = build_fit_blob(work, inst_kernel_lzma, dtb_bytes, int(time.time()))
            inst_path = out_dir / "openwrt-airoha-en7523-vnpt_g040_ns-ab-installer-initramfs.itb"
            inst_path.write_bytes(inst_fit)
            verify_fit_integrity(inst_path, INSTALLER_MAX, inst_vmlinux)
            inst16_path = out_dir / "openwrt-airoha-en7523-vnpt_g040_ns-ab-installer-kernel16m.bin"
            inst16 = inst_fit.ljust(INSTALLER_MAX, b"\xff")
            inst16_path.write_bytes(inst16)
            print(
                f"[+] Built & verified RAM installer: {inst_path.name} "
                f"({len(inst_fit)} B) and {inst16_path.name} "
                f"(sha256={hashlib.sha256(inst16).hexdigest()})"
            )

        if not args.keep_work:
            shutil.rmtree(rdir, ignore_errors=True)
    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)

    print()
    print(f"Images written to {out_dir}")
    print("Flash only the inactive slot and follow docs/flashing.md:")
    print("  * never write mtd0 (vendor U-Boot), reservearea, or the BMT pool")
    print("  * never write a 13 MiB installer FIT into kernel_a/kernel_b")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
