#!/usr/bin/env python3
"""Pack or validate the raw OpenWrt image used by the G040-NS mod.

The bootloader reads an 8 MiB bare FIT image from the beginning of the free
28 MiB region before reservearea. The following 20 MiB are an OpenWrt rootfs
(normally squashfs with a JFFS2 overlay area). This tool only creates local
files; it does not include a flash writer.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

from g040ns_pack import Fdt


FDT_MAGIC = 0xD00DFEED
SLOT_SIZE = 0x01C00000
KERNEL_SIZE = 0x00800000
ROOTFS_SIZE = SLOT_SIZE - KERNEL_SIZE


def die(message: str) -> None:
    raise SystemExit(f"error: {message}")


def fit_size(data: bytes) -> int:
    if len(data) < 8:
        die("kernel input is smaller than a FDT header")
    magic, total_size = struct.unpack_from(">II", data)
    if magic != FDT_MAGIC:
        die("kernel input is not a bare FIT/DTB (expected d00dfeed at byte zero)")
    if total_size < 40 or total_size > len(data):
        die(f"invalid FIT total size 0x{total_size:x}")
    try:
        fdt = Fdt(data[:total_size])
        default = fdt.prop("/configurations", "default").rstrip(b"\0").decode("ascii")
        config_path = f"/configurations/{default}"
        kernel = fdt.prop(config_path, "kernel").rstrip(b"\0").decode("ascii")
        fdt_name = fdt.prop(config_path, "fdt").rstrip(b"\0").decode("ascii")
        if fdt.prop(f"/images/{kernel}", "type").rstrip(b"\0") != b"kernel":
            die("default FIT configuration does not name a kernel image")
        if fdt.prop(f"/images/{kernel}", "arch").rstrip(b"\0") != b"arm":
            die("FIT kernel architecture is not arm")
        if fdt.prop(f"/images/{fdt_name}", "type").rstrip(b"\0") != b"flat_dt":
            die("default FIT configuration does not name a flattened DT")
    except (SystemExit, UnicodeDecodeError):
        raise
    except Exception as exc:
        die(f"input is an FDT but not a bootable ARM FIT: {exc}")
    return total_size


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_slot(data: bytes) -> tuple[int, int]:
    if len(data) != SLOT_SIZE:
        die(f"slot image must be 0x{SLOT_SIZE:x} bytes, got 0x{len(data):x}")
    total_size = fit_size(data[:KERNEL_SIZE])
    if total_size > KERNEL_SIZE:
        die("FIT exceeds the 8 MiB bootloader read window")
    return total_size, len(data[KERNEL_SIZE:].rstrip(b"\xff"))


def command_pack(args: argparse.Namespace) -> None:
    kernel = Path(args.kernel).read_bytes()
    rootfs = Path(args.rootfs).read_bytes()
    total_size = fit_size(kernel)
    if len(kernel) != total_size:
        die(
            "kernel input contains trailing bytes; pass the standalone "
            "*-uImage.itb / FIT artifact, not a combined sysupgrade image"
        )
    if len(kernel) > KERNEL_SIZE:
        die(f"FIT is 0x{len(kernel):x}; the kernel region is only 0x{KERNEL_SIZE:x}")
    if len(rootfs) > ROOTFS_SIZE:
        die(f"rootfs is 0x{len(rootfs):x}; the rootfs region is only 0x{ROOTFS_SIZE:x}")

    image = kernel.ljust(KERNEL_SIZE, b"\xff") + rootfs.ljust(ROOTFS_SIZE, b"\xff")
    verify_slot(image)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(image)
    print(f"wrote: {output}")
    print(f"fit_size: 0x{total_size:x}")
    print(f"rootfs_size: 0x{len(rootfs):x}")
    print(f"slot_size: 0x{len(image):x}")
    print(f"sha256: {digest(image)}")


def command_inspect(args: argparse.Namespace) -> None:
    image = Path(args.image).read_bytes()
    total_size, rootfs_size = verify_slot(image)
    print(f"image: {args.image}")
    print(f"fit_size: 0x{total_size:x}")
    print(f"rootfs_payload_size: 0x{rootfs_size:x}")
    print(f"slot_size: 0x{len(image):x}")
    print(f"sha256: {digest(image)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    pack = sub.add_parser("pack", help="combine a bare FIT and rootfs into the 28 MiB region")
    pack.add_argument("kernel", help="standalone bare FIT (*.itb) no larger than 8 MiB")
    pack.add_argument("rootfs", help="rootfs payload no larger than 20 MiB")
    pack.add_argument("output")
    pack.set_defaults(func=command_pack)
    inspect = sub.add_parser("inspect", help="validate a packed slot image")
    inspect.add_argument("image")
    inspect.set_defaults(func=command_inspect)
    args = parser.parse_args()
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
