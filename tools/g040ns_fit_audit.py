#!/usr/bin/env python3
"""Kiểm tra FIT initramfs trước khi boot RAM trên VNPT G-040NS.

Tool chỉ đọc hai artifact cục bộ. Nó lấy loadaddr từ environment của
bootloader, xác minh FIT ARM và tính vùng giải nén để phát hiện đè RAM trước
khi đưa image vào TFTP/serial.
"""

from __future__ import annotations

import argparse
import gzip
import lzma
import struct
import sys
import zlib
from pathlib import Path

from g040ns_pack import Fdt


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BOOTLOADER = ROOT / "artifacts" / "g040ns" / "bootloader-040ns-dualboot-live.bin"
RAM_BASE = 0x80000000
RAM_BYTES = 0x20000000
RESERVED_BYTES = 0x00200000


def die(message: str) -> None:
    raise SystemExit(f"error: {message}")


IMAGE_SIZE = 0x80000
ENV_OFFSET = 0x7C000
ENV_SIZE = 0x4000


def decode_env(image: bytes) -> dict[str, str]:
    """Read a legacy CRC32 + NUL-separated U-Boot environment from mtd0."""
    if len(image) != IMAGE_SIZE:
        die(f"expected a 0x{IMAGE_SIZE:x}-byte bootloader, got 0x{len(image):x}")

    raw = image[ENV_OFFSET : ENV_OFFSET + ENV_SIZE]
    stored_crc = struct.unpack_from("<I", raw)[0]
    calculated_crc = zlib.crc32(raw[4:]) & 0xFFFFFFFF
    if stored_crc != calculated_crc:
        die(
            "environment CRC mismatch "
            f"(stored 0x{stored_crc:08x}, calculated 0x{calculated_crc:08x})"
        )

    end = raw[4:].find(b"\0\0")
    if end < 0:
        die("environment is missing its double-NUL terminator")

    variables: dict[str, str] = {}
    for record in raw[4 : 4 + end].split(b"\0"):
        if not record:
            continue
        try:
            key, value = record.decode("ascii").split("=", 1)
        except ValueError as exc:
            raise SystemExit(f"error: malformed environment record {record!r}") from exc
        variables[key] = value
    return variables


def c_string(fdt: Fdt, path: str, name: str) -> str:
    return fdt.prop(path, name).split(b"\0", 1)[0].decode("ascii")


def u32(fdt: Fdt, path: str, name: str) -> int:
    value = fdt.prop(path, name)
    if len(value) != 4:
        die(f"FIT property {path}:{name} is not a u32")
    return int.from_bytes(value, "big")


def overlaps(start_a: int, end_a: int, start_b: int, end_b: int) -> bool:
    return start_a < end_b and start_b < end_a


def uncompressed_size(payload: bytes, compression: str) -> int:
    try:
        if compression == "none":
            return len(payload)
        if compression == "lzma":
            return len(lzma.decompress(payload))
        if compression == "gzip":
            return len(gzip.decompress(payload))
    except (OSError, EOFError, lzma.LZMAError) as exc:
        die(f"cannot decompress kernel payload ({compression}): {exc}")
    die(f"unsupported kernel compression {compression!r}")


def parse_int(value: str) -> int:
    try:
        return int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer {value!r}") from exc


def audit(
    fit_path: Path,
    bootloader_path: Path,
    ram_base: int,
    ram_bytes: int,
    reserved_bytes: int,
) -> None:
    fit = fit_path.read_bytes()
    fdt = Fdt(fit)
    if fdt.total_size != len(fit):
        die(
            f"FIT has trailing or missing data: header=0x{fdt.total_size:x}, "
            f"file=0x{len(fit):x}"
        )

    default_config = c_string(fdt, "/configurations", "default")
    config_path = f"/configurations/{default_config}"
    kernel_name = c_string(fdt, config_path, "kernel")
    fdt_name = c_string(fdt, config_path, "fdt")
    kernel_path = f"/images/{kernel_name}"
    fdt_path = f"/images/{fdt_name}"

    if c_string(fdt, kernel_path, "type") != "kernel":
        die("default FIT configuration does not point to a kernel image")
    if c_string(fdt, kernel_path, "arch") != "arm":
        die("FIT kernel architecture is not arm")
    if c_string(fdt, kernel_path, "os") != "linux":
        die("FIT kernel operating system is not linux")
    if c_string(fdt, fdt_path, "type") != "flat_dt":
        die("default FIT configuration does not point to a DTB")

    payload = fdt.prop(kernel_path, "data")
    compression = c_string(fdt, kernel_path, "compression")
    kernel_load = u32(fdt, kernel_path, "load")
    kernel_entry = u32(fdt, kernel_path, "entry")
    runtime_size = uncompressed_size(payload, compression)
    runtime_end = kernel_load + runtime_size

    env = decode_env(bootloader_path.read_bytes())
    if "loadaddr" not in env:
        die("bootloader environment has no loadaddr")
    tftp_start = parse_int(env["loadaddr"])
    tftp_end = tftp_start + len(fit)
    ram_end = ram_base + ram_bytes
    reserved_end = ram_base + reserved_bytes

    if kernel_load < reserved_end:
        die(
            f"kernel runtime starts in reserved RAM: 0x{kernel_load:08x} "
            f"< 0x{reserved_end:08x}"
        )
    if kernel_load < ram_base or runtime_end > ram_end:
        die("kernel runtime range is outside configured RAM")
    if tftp_start < reserved_end or tftp_end > ram_end:
        die("TFTP source range is outside safe RAM")
    if overlaps(kernel_load, runtime_end, tftp_start, tftp_end):
        die("TFTP source overlaps the decompressed kernel runtime range")

    if runtime_end <= tftp_start:
        gap = tftp_start - runtime_end
    else:
        gap = kernel_load - tftp_end

    print(f"fit={fit_path}")
    print(f"bootloader={bootloader_path}")
    print(f"fit_bytes={len(fit)}")
    print(f"fit_config={default_config}")
    print(f"kernel_compression={compression}")
    print(f"kernel_payload_bytes={len(payload)}")
    print(f"kernel_runtime_bytes={runtime_size}")
    print(f"kernel_load=0x{kernel_load:08x}")
    print(f"kernel_entry=0x{kernel_entry:08x}")
    print(f"kernel_runtime_end=0x{runtime_end:08x}")
    print(f"tftp_loadaddr=0x{tftp_start:08x}")
    print(f"tftp_source_end=0x{tftp_end:08x}")
    print(f"nearest_runtime_gap_bytes={gap}")
    print("result=PASS: FIT is safe for this RAM/TFTP layout")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fit", type=Path, help="FIT initramfs standalone")
    parser.add_argument(
        "--bootloader",
        type=Path,
        default=DEFAULT_BOOTLOADER,
        help="mtd0 dual-boot image whose loadaddr will be used",
    )
    parser.add_argument("--ram-base", type=parse_int, default=RAM_BASE)
    parser.add_argument("--ram-bytes", type=parse_int, default=RAM_BYTES)
    parser.add_argument("--reserved-bytes", type=parse_int, default=RESERVED_BYTES)
    args = parser.parse_args()
    audit(args.fit, args.bootloader, args.ram_base, args.ram_bytes, args.reserved_bytes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
