#!/usr/bin/env python3
"""
Pack/unpack VNPT GW040-NS raw tclinux images.

This handles the direct-MTD image format:

    HDR2 header (0x100 bytes) + FIT payload + 0xff padding to partition size

It deliberately does not build the CSC trailer used by the web upgrader.  The
CSC signature is only needed for the web upload path, not for a raw tclinux
partition image.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path


HDR_SIZE = 0x100
DEFAULT_PARTITION_SIZE = 0x1E00000
FDT_MAGIC = 0xD00DFEED

FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9


def die(msg: str) -> None:
    raise SystemExit(f"error: {msg}")


def parse_int(value: str) -> int:
    return int(value, 0)


def align4(value: int) -> int:
    return (value + 3) & ~3


def u32be(data: bytes) -> int:
    if len(data) != 4:
        die(f"expected u32 property, got {len(data)} bytes")
    return struct.unpack(">I", data)[0]


def u32le(value: int) -> bytes:
    return struct.pack("<I", value)


def sha1_words(data: bytes) -> str:
    digest = hashlib.sha1(data).digest()
    words = struct.unpack(">5I", digest)
    return " ".join(f"0x{word:08x}" for word in words)


def c_string(data: bytes) -> str:
    return data.rstrip(b"\x00").decode("ascii")


class Fdt:
    def __init__(self, blob: bytes):
        header = struct.unpack(">10I", blob[:40])
        (
            magic,
            self.total_size,
            self.off_struct,
            self.off_strings,
            self.off_reserve,
            self.version,
            self.last_comp_version,
            self.boot_cpuid,
            self.size_strings,
            self.size_struct,
        ) = header
        if magic != FDT_MAGIC:
            die("FIT payload is not an FDT/DTB")
        self.blob = blob
        self.props: dict[tuple[str, str], bytes] = {}
        self.prop_offsets: dict[tuple[str, str], tuple[int, int]] = {}
        self._parse()

    def _parse(self) -> None:
        strings = self.blob[self.off_strings : self.off_strings + self.size_strings]
        pos = self.off_struct
        end = self.off_struct + self.size_struct
        stack: list[str] = []

        while pos < end:
            token = struct.unpack_from(">I", self.blob, pos)[0]
            pos += 4

            if token == FDT_BEGIN_NODE:
                nul = self.blob.index(b"\x00", pos)
                name = self.blob[pos:nul].decode("ascii")
                pos = align4(nul + 1)
                stack.append(name)
            elif token == FDT_END_NODE:
                if stack:
                    stack.pop()
            elif token == FDT_PROP:
                length, nameoff = struct.unpack_from(">II", self.blob, pos)
                pos += 8
                data_start = pos
                data = self.blob[pos : pos + length]
                pos = align4(pos + length)
                nul = strings.index(b"\x00", nameoff)
                prop_name = strings[nameoff:nul].decode("ascii")
                path = "/" + "/".join(item for item in stack if item)
                self.props[(path, prop_name)] = data
                self.prop_offsets[(path, prop_name)] = (data_start, length)
            elif token == FDT_NOP:
                continue
            elif token == FDT_END:
                break
            else:
                die(f"bad FDT token 0x{token:x} at 0x{pos - 4:x}")

    def prop(self, path: str, name: str) -> bytes:
        key = (path, name)
        if key not in self.props:
            die(f"missing FIT property {path}:{name}")
        return self.props[key]

    def prop_offset(self, path: str, name: str) -> tuple[int, int]:
        key = (path, name)
        if key not in self.prop_offsets:
            die(f"missing FIT property offset {path}:{name}")
        return self.prop_offsets[key]

    def image_child_nodes(self) -> list[str]:
        """Direct child node paths of /images, e.g. /images/kernel-1.

        Works for both vendor (@1) and OpenWrt (dash) FIT node naming.
        """
        nodes: set[str] = set()
        for path, _name in self.props:
            if path.startswith("/images/"):
                top = path[len("/images/") :].split("/", 1)[0]
                if top:
                    nodes.add("/images/" + top)
        return sorted(nodes)

    def find_image_by_type(self, image_type: str) -> str | None:
        """Return the /images child node whose `type` matches, or None."""
        for node in self.image_child_nodes():
            key = (node, "type")
            if key in self.props and c_string(self.props[key]) == image_type:
                return node
        return None


def read_raw_image(path: Path) -> tuple[bytearray, bytes, int]:
    raw = bytearray(path.read_bytes())
    if len(raw) < HDR_SIZE:
        die("image is smaller than HDR2 header")
    if raw[:4] != b"HDR2":
        die("image does not start with HDR2")
    hdr_size = struct.unpack_from("<I", raw, 4)[0]
    total_size = struct.unpack_from("<I", raw, 8)[0]
    if hdr_size != HDR_SIZE:
        die(f"unexpected HDR2 header size 0x{hdr_size:x}")
    if total_size > len(raw):
        die(f"HDR2 total_size 0x{total_size:x} exceeds file size 0x{len(raw):x}")
    fit = bytes(raw[HDR_SIZE:total_size])
    return raw, fit, total_size


def image_info(path: Path) -> dict[str, object]:
    raw, fit, total_size = read_raw_image(path)
    header_crc = struct.unpack_from("<I", raw, 0x0C)[0]
    computed_crc = (~zlib.crc32(fit)) & 0xFFFFFFFF
    fdt = Fdt(fit)

    info: dict[str, object] = {
        "path": str(path),
        "file_size": len(raw),
        "hdr_total_size": total_size,
        "fit_size": len(fit),
        "hdr_crc": header_crc,
        "computed_crc": computed_crc,
        "version": raw[0x10:0x30].rstrip(b"\x00").decode("ascii", "replace"),
        "product": raw[0x30:0x50].rstrip(b"\x00").decode("ascii", "replace"),
        "kernel_size_hdr": struct.unpack_from("<I", raw, 0x50)[0],
        "rootfs_size_hdr": struct.unpack_from("<I", raw, 0x54)[0],
    }

    for node in ("fdt@1", "kernel@1", "filesystem@1"):
        path_node = f"/images/{node}"
        data = fdt.prop(path_node, "data")
        data_offset, data_len = fdt.prop_offset(path_node, "data")
        info[node] = {
            "description": c_string(fdt.prop(path_node, "description")),
            "type": c_string(fdt.prop(path_node, "type")),
            "compression": c_string(fdt.prop(path_node, "compression")),
            "data_offset": data_offset,
            "data_len": data_len,
            "sha1": hashlib.sha1(data).hexdigest(),
            "stored_sha1": fdt.prop(f"{path_node}/hash@1", "value").hex(),
        }
    return info


def print_info(path: Path) -> None:
    # Auto-detect layout: a stock image has the vendor nodes
    # fdt@1/kernel@1/filesystem@1; an OpenWrt (or wrap-fit) image uses
    # kernel-1/fdt-1 and has no separate filesystem node. Fall back to the
    # generic printer so `inspect` works on both.
    _, fit, _ = read_raw_image(path)
    if ("/images/fdt@1", "data") not in Fdt(fit).props:
        wrap_info(path)
        return
    info = image_info(path)
    print(f"path: {info['path']}")
    print(f"file_size: 0x{info['file_size']:x}")
    print(f"hdr_total_size: 0x{info['hdr_total_size']:x}")
    print(f"fit_size: 0x{info['fit_size']:x}")
    print(f"hdr_crc: 0x{info['hdr_crc']:08x}")
    print(f"computed_crc: 0x{info['computed_crc']:08x}")
    print(f"version: {info['version']!r}")
    print(f"product: {info['product']!r}")
    print(f"kernel_size_hdr: 0x{info['kernel_size_hdr']:x}")
    print(f"rootfs_size_hdr: 0x{info['rootfs_size_hdr']:x}")
    for node in ("fdt@1", "kernel@1", "filesystem@1"):
        item = info[node]
        print(
            f"{node}: offset=0x{item['data_offset']:x} len=0x{item['data_len']:x} "
            f"sha1={item['sha1']} stored={item['stored_sha1']}"
        )


def extract_image(raw_path: Path, out_dir: Path) -> None:
    _, fit, _ = read_raw_image(raw_path)
    fdt = Fdt(fit)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "fit.itb").write_bytes(fit)
    for node, name in (
        ("fdt@1", "fdt.dtb"),
        ("kernel@1", "kernel.lzma"),
        ("filesystem@1", "rootfs.squashfs"),
    ):
        (out_dir / name).write_bytes(fdt.prop(f"/images/{node}", "data"))
    print_info(raw_path)
    print(f"extracted to: {out_dir}")


def dts_string(base_fit: Fdt, fdt_path: Path, kernel_path: Path, rootfs_path: Path) -> str:
    timestamp = u32be(base_fit.prop("/", "timestamp"))
    root_desc = c_string(base_fit.prop("/", "description"))
    fdt_desc = c_string(base_fit.prop("/images/fdt@1", "description"))
    kernel_desc = c_string(base_fit.prop("/images/kernel@1", "description"))
    rootfs_desc = c_string(base_fit.prop("/images/filesystem@1", "description"))
    load = u32be(base_fit.prop("/images/kernel@1", "load"))
    entry = u32be(base_fit.prop("/images/kernel@1", "entry"))

    fdt_data = fdt_path.read_bytes()
    kernel_data = kernel_path.read_bytes()
    rootfs_data = rootfs_path.read_bytes()

    return f"""/dts-v1/;

/ {{
    timestamp = <0x{timestamp:08x}>;
    description = "{root_desc}";
    #address-cells = <0x01>;

    images {{
        fdt@1 {{
            description = "{fdt_desc}";
            data = /incbin/("{fdt_path.name}");
            type = "flat_dt";
            arch = "arm";
            compression = "none";

            hash@1 {{
                value = <{sha1_words(fdt_data)}>;
                algo = "sha1";
            }};
        }};

        kernel@1 {{
            description = "{kernel_desc}";
            data = /incbin/("{kernel_path.name}");
            type = "kernel";
            arch = "arm";
            os = "linux";
            compression = "lzma";
            load = <0x{load:08x}>;
            entry = <0x{entry:08x}>;

            hash@1 {{
                value = <{sha1_words(kernel_data)}>;
                algo = "sha1";
            }};
        }};

        filesystem@1 {{
            description = "{rootfs_desc}";
            data = /incbin/("{rootfs_path.name}");
            type = "filesystem";
            arch = "arm";
            os = "linux";
            compression = "none";

            hash@1 {{
                value = <{sha1_words(rootfs_data)}>;
                algo = "sha1";
            }};
        }};
    }};

    configurations {{
        default = "conf@1";

        conf@1 {{
            description = "Boot Linux kernel with FDT blob";
            fdt = "fdt@1";
            kernel = "kernel@1";
            filesystem = "filesystem@1";
        }};
    }};
}};
"""


def run_dtc(dts_path: Path, out_fit: Path) -> None:
    dtc = shutil.which("dtc")
    if not dtc:
        die("dtc not found in PATH")
    subprocess.run(
        [dtc, "-I", "dts", "-O", "dtb", "-p", "0", "-o", str(out_fit), str(dts_path)],
        check=True,
    )


def set_header_string(header: bytearray, offset: int, length: int, value: str) -> None:
    data = value.encode("ascii")
    if len(data) >= length:
        die(f"header string {value!r} is too long for {length} bytes")
    header[offset : offset + length] = b"\x00" * length
    header[offset : offset + len(data)] = data


def pack_image(
    base_raw: Path,
    rootfs: Path,
    out_raw: Path,
    partition_size: int,
    version: str | None,
    keep_tmp: Path | None,
) -> None:
    base, base_fit_blob, _ = read_raw_image(base_raw)
    base_fit = Fdt(base_fit_blob)

    tmp_ctx = tempfile.TemporaryDirectory(prefix="g040ns-pack-") if keep_tmp is None else None
    work = keep_tmp if keep_tmp is not None else Path(tmp_ctx.name)
    work.mkdir(parents=True, exist_ok=True)

    fdt_path = work / "fdt.dtb"
    kernel_path = work / "kernel.lzma"
    rootfs_path = work / "rootfs.squashfs"
    dts_path = work / "image.its"
    fit_path = work / "fit.itb"

    fdt_path.write_bytes(base_fit.prop("/images/fdt@1", "data"))
    kernel_path.write_bytes(base_fit.prop("/images/kernel@1", "data"))
    rootfs_path.write_bytes(rootfs.read_bytes())
    dts_path.write_text(dts_string(base_fit, fdt_path, kernel_path, rootfs_path), encoding="ascii")
    run_dtc(dts_path, fit_path)

    fit_blob = fit_path.read_bytes()
    total_size = HDR_SIZE + len(fit_blob)
    if total_size > partition_size:
        die(f"image 0x{total_size:x} exceeds partition size 0x{partition_size:x}")

    header = bytearray(base[:HDR_SIZE])
    header[0:4] = b"HDR2"
    header[4:8] = u32le(HDR_SIZE)
    header[8:12] = u32le(total_size)
    header[12:16] = u32le((~zlib.crc32(fit_blob)) & 0xFFFFFFFF)
    header[0x50:0x54] = u32le(len(base_fit.prop("/images/kernel@1", "data")))
    header[0x54:0x58] = u32le(rootfs.stat().st_size)
    if version is not None:
        set_header_string(header, 0x10, 0x20, version if version.endswith("\n") else version + "\n")

    image = bytes(header) + fit_blob
    image += b"\xFF" * (partition_size - len(image))
    out_raw.parent.mkdir(parents=True, exist_ok=True)
    out_raw.write_bytes(image)

    print(f"wrote: {out_raw}")
    print_info(out_raw)
    if tmp_ctx is not None:
        tmp_ctx.cleanup()
    else:
        print(f"kept work dir: {work}")


def wrap_info(path: Path) -> None:
    """Print HDR2 header + generic FIT image-node listing.

    Unlike print_info(), this does not assume the vendor node names
    fdt@1/kernel@1/filesystem@1, so it also works for an OpenWrt FIT
    (kernel-1/fdt-1/config-1) that has just been wrapped.
    """
    raw, fit, total_size = read_raw_image(path)
    header_crc = struct.unpack_from("<I", raw, 0x0C)[0]
    computed_crc = (~zlib.crc32(fit)) & 0xFFFFFFFF
    fdt = Fdt(fit)
    print(f"path: {path}")
    print(f"file_size: 0x{len(raw):x}")
    print(f"hdr_total_size: 0x{total_size:x}")
    print(f"fit_size: 0x{len(fit):x}")
    print(f"hdr_crc: 0x{header_crc:08x}")
    print(f"computed_crc: 0x{computed_crc:08x}")
    print(f"crc_ok: {header_crc == computed_crc}")
    version = raw[0x10:0x30].rstrip(b"\x00").decode("ascii", "replace")
    product = raw[0x30:0x50].rstrip(b"\x00").decode("ascii", "replace")
    print(f"version: {version!r}")
    print(f"product: {product!r}")
    print(f"kernel_size_hdr: 0x{struct.unpack_from('<I', raw, 0x50)[0]:x}")
    print(f"rootfs_size_hdr: 0x{struct.unpack_from('<I', raw, 0x54)[0]:x}")
    for node in fdt.image_child_nodes():
        def opt(name: str) -> str:
            key = (node, name)
            return c_string(fdt.props[key]) if key in fdt.props else "-"
        data_offset, data_len = fdt.prop_offset(node, "data")
        data = fdt.prop(node, "data")
        print(
            f"{node}: type={opt('type')} compression={opt('compression')} "
            f"offset=0x{data_offset:x} len=0x{data_len:x} "
            f"sha1={hashlib.sha1(data).hexdigest()}"
        )


def wrap_fit(
    fit_path: Path,
    base_raw: Path,
    out_raw: Path,
    partition_size: int,
    version: str | None,
) -> None:
    """Wrap an OpenWrt FIT (raw d00dfeed .itb) in a vendor HDR2 container.

    The vendor `flash imgread 2048; bootm` path reads HDR2+FIT from the
    tclinux/tclinux_slave slot, so a raw OpenWrt FIT must be wrapped to boot
    from NAND. The HDR2 header template is copied byte-for-byte from a real
    stock image (--base) so every vendor-specific field beyond the four we
    must recompute (magic, header size, total size, payload CRC) is preserved.
    kernel_size is set from the FIT's kernel node; rootfs_size is 0 because an
    OpenWrt initramfs FIT carries no separate rootfs (root= is irrelevant).
    """
    fit_blob = fit_path.read_bytes()
    if len(fit_blob) < 4 or struct.unpack_from(">I", fit_blob, 0)[0] != FDT_MAGIC:
        die(
            "input is not a raw FIT (missing d00dfeed magic); pass the OpenWrt "
            "*-initramfs-kernel.bin, not a wrapped/HDR2 image"
        )
    fdt = Fdt(fit_blob)  # validates the FIT is a well-formed FDT

    base = bytearray(base_raw.read_bytes())
    if len(base) < HDR_SIZE or base[:4] != b"HDR2":
        die("--base must be a stock HDR2 image (its header is the template)")

    total_size = HDR_SIZE + len(fit_blob)
    if total_size > partition_size:
        die(
            f"wrapped image 0x{total_size:x} exceeds partition size "
            f"0x{partition_size:x}"
        )

    kernel_node = fdt.find_image_by_type("kernel")
    kernel_len = fdt.prop_offset(kernel_node, "data")[1] if kernel_node else len(fit_blob)

    header = bytearray(base[:HDR_SIZE])
    header[0:4] = b"HDR2"
    header[4:8] = u32le(HDR_SIZE)
    header[8:12] = u32le(total_size)
    header[12:16] = u32le((~zlib.crc32(fit_blob)) & 0xFFFFFFFF)
    header[0x50:0x54] = u32le(kernel_len)
    header[0x54:0x58] = u32le(0)
    if version is not None:
        set_header_string(header, 0x10, 0x20, version if version.endswith("\n") else version + "\n")

    image = bytes(header) + fit_blob
    image += b"\xFF" * (partition_size - len(image))
    out_raw.parent.mkdir(parents=True, exist_ok=True)
    out_raw.write_bytes(image)

    print(f"wrote: {out_raw}")
    wrap_info(out_raw)
    print(
        "\nNEXT: verify iminfo on the real device before flipping the "
        "dual-image flag. tclinux (stock) stays as fallback."
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_info = sub.add_parser("inspect", help="inspect a raw tclinux image")
    p_info.add_argument("image", type=Path)

    p_extract = sub.add_parser("extract", help="extract FIT, kernel, FDT and rootfs")
    p_extract.add_argument("image", type=Path)
    p_extract.add_argument("out_dir", type=Path)

    p_pack = sub.add_parser("pack", help="pack a raw direct-MTD tclinux image")
    p_pack.add_argument("--base", type=Path, required=True, help="base raw tclinux image")
    p_pack.add_argument("--rootfs", type=Path, required=True, help="new rootfs.squashfs")
    p_pack.add_argument("--out", type=Path, required=True, help="output raw tclinux image")
    p_pack.add_argument("--partition-size", type=parse_int, default=DEFAULT_PARTITION_SIZE)
    p_pack.add_argument("--version", help="optional HDR2 version string")
    p_pack.add_argument("--keep-work-dir", type=Path, help="keep intermediate FIT/DTS files here")

    p_wrap = sub.add_parser(
        "wrap-fit",
        help="wrap an OpenWrt FIT (.itb) in a vendor HDR2 container for a NAND slot",
    )
    p_wrap.add_argument("--fit", type=Path, required=True,
                        help="raw OpenWrt FIT, e.g. *-initramfs-kernel.bin (starts with d00dfeed)")
    p_wrap.add_argument("--base", type=Path, required=True,
                        help="stock HDR2 image used only as the header template (e.g. codex_tclinux.bin)")
    p_wrap.add_argument("--out", type=Path, required=True, help="output HDR2-wrapped slot image")
    p_wrap.add_argument("--partition-size", type=parse_int, default=DEFAULT_PARTITION_SIZE)
    p_wrap.add_argument("--version", help="optional HDR2 version string (default: keep base)")

    args = parser.parse_args(argv)
    if args.cmd == "inspect":
        print_info(args.image)
    elif args.cmd == "extract":
        extract_image(args.image, args.out_dir)
    elif args.cmd == "pack":
        pack_image(args.base, args.rootfs, args.out, args.partition_size, args.version, args.keep_work_dir)
    elif args.cmd == "wrap-fit":
        wrap_fit(args.fit, args.base, args.out, args.partition_size, args.version)
    else:
        die(f"unknown command {args.cmd}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
