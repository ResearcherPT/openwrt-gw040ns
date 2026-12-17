#!/usr/bin/env python3
"""
Build and flash a VNPT GW040-NS direct-MTD firmware image.

Input:
  - a stock/base raw tclinux image, used for HDR2/FIT/FDT/kernel metadata
  - a modded extracted rootfs directory

Output:
  - rootfs.squashfs
  - raw tclinux/tclinux_slave image suitable for direct MTD write

This script intentionally builds the raw MTD image format only:
  HDR2 header + FIT payload + 0xff padding

It does not build the CSC trailer used by the web updater.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import g040ns_pack


DEFAULT_HOST = os.environ.get("G040NS_HOST", "")
DEFAULT_USER = os.environ.get("G040NS_USER", "admin")
DEFAULT_PASSWORD = os.environ.get("G040NS_PASSWORD", "")
DEFAULT_REMOTE_TMP = "/tmp/var/tmp"
PARTITION_SIZE = g040ns_pack.DEFAULT_PARTITION_SIZE


class Fatal(RuntimeError):
    pass


def log(msg: str) -> None:
    print(f"[*] {msg}", flush=True)


def ok(msg: str) -> None:
    print(f"[+] {msg}", flush=True)


def warn(msg: str) -> None:
    print(f"[!] {msg}", flush=True)


def die(msg: str) -> None:
    raise Fatal(msg)


def need_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        die(f"missing required tool in PATH: {name}")
    return path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_local(argv: list[str], *, stdin_path: Path | None = None, timeout: int | None = None) -> subprocess.CompletedProcess:
    stdin = None
    try:
        if stdin_path is not None:
            stdin = stdin_path.open("rb")
        return subprocess.run(
            argv,
            stdin=stdin,
            text=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
    finally:
        if stdin is not None:
            stdin.close()


class SshDevice:
    def __init__(
        self,
        host: str,
        user: str,
        password: str,
        port: int = 22,
        retry_forever: bool = False,
        retry_delay: int = 8,
    ) -> None:
        self.host = host
        self.user = user
        self.password = password
        self.port = port
        self.retry_forever = retry_forever
        self.retry_delay = retry_delay

    def _ssh_base(self) -> list[str]:
        return [
            "sshpass",
            "-p",
            self.password,
            "ssh",
            "-p",
            str(self.port),
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ServerAliveInterval=5",
            "-o",
            "ServerAliveCountMax=1",
            "-o",
            "ConnectTimeout=10",
            f"{self.user}@{self.host}",
        ]

    def run(
        self,
        cmd: str,
        *,
        check: bool = True,
        timeout: int | None = 120,
        retry: bool | None = None,
    ) -> str:
        do_retry = self.retry_forever if retry is None else retry
        attempt = 0
        while True:
            attempt += 1
            cp = run_local(self._ssh_base() + [cmd], timeout=timeout)
            out = cp.stdout.decode("utf-8", "replace")
            if cp.returncode == 0 or not check:
                return out
            if not do_retry:
                die(f"ssh command failed rc={cp.returncode}: {cmd}\n{out}")
            warn(f"ssh failed rc={cp.returncode}; retrying in {self.retry_delay}s: {cmd}")
            if out.strip():
                print(out.strip(), flush=True)
            time.sleep(self.retry_delay)

    def upload(self, local: Path, remote: str) -> None:
        size = local.stat().st_size
        attempt = 0
        while True:
            attempt += 1
            log(f"upload attempt {attempt}: {local} -> {self.host}:{remote} ({size} bytes)")
            cp = run_local(self._ssh_base() + [f"cat > {shq(remote)}"], stdin_path=local, timeout=None)
            out = cp.stdout.decode("utf-8", "replace")
            if cp.returncode == 0:
                remote_size = self.remote_size(remote)
                if remote_size == size:
                    ok(f"remote upload size OK: {remote_size} bytes")
                    return
                warn(f"remote upload size mismatch: local={size} remote={remote_size}")
            else:
                warn(f"upload failed rc={cp.returncode}")
                if out.strip():
                    print(out.strip(), flush=True)
            if not self.retry_forever:
                die("upload failed")
            time.sleep(self.retry_delay)

    def stream_sha256(self, remote: str) -> str:
        attempt = 0
        while True:
            attempt += 1
            log(f"stream sha256 attempt {attempt}: {remote}")
            cp = run_local(self._ssh_base() + [f"cat {shq(remote)}"], timeout=None)
            if cp.returncode == 0:
                return hashlib.sha256(cp.stdout).hexdigest()
            out = cp.stdout.decode("utf-8", "replace")
            warn(f"stream failed rc={cp.returncode}: {out.strip()}")
            if not self.retry_forever:
                die("remote stream failed")
            time.sleep(self.retry_delay)

    def remote_size(self, remote: str) -> int:
        out = self.run(f"ls -l {shq(remote)}", timeout=30)
        for line in out.splitlines():
            if remote in line:
                parts = line.split()
                if len(parts) >= 5:
                    try:
                        return int(parts[4])
                    except ValueError:
                        pass
        return 0

    def wait_shell(self, expected_cmdline: str | None = None) -> str:
        while True:
            out = self.run("cat /proc/cmdline", check=False, timeout=30, retry=False)
            if out.strip():
                if expected_cmdline is None or expected_cmdline in out:
                    return out.strip()
                warn(f"shell is up but cmdline does not match yet: {out.strip()}")
            time.sleep(self.retry_delay)


def shq(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def copy_rootfs_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    src = src.resolve()

    skipped: list[str] = []
    for root, dirs, files in os.walk(src, topdown=True, followlinks=False):
        root_path = Path(root)
        rel_root = root_path.relative_to(src)
        out_root = dst / rel_root
        out_root.mkdir(exist_ok=True)

        for name in list(dirs):
            in_path = root_path / name
            rel = in_path.relative_to(src)
            out_path = dst / rel
            st = os.lstat(in_path)
            mode = stat.S_IFMT(st.st_mode)
            if mode == stat.S_IFLNK:
                if out_path.exists() or out_path.is_symlink():
                    out_path.unlink()
                os.symlink(os.readlink(in_path), out_path)
                dirs.remove(name)
            elif mode == stat.S_IFDIR:
                out_path.mkdir(exist_ok=True)
                os.chmod(out_path, stat.S_IMODE(st.st_mode))
            else:
                skipped.append(str(rel))
                dirs.remove(name)

        for name in files:
            in_path = root_path / name
            rel = in_path.relative_to(src)
            out_path = dst / rel
            st = os.lstat(in_path)
            mode = stat.S_IFMT(st.st_mode)
            if mode == stat.S_IFREG:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(in_path, out_path, follow_symlinks=False)
            elif mode == stat.S_IFLNK:
                if out_path.exists() or out_path.is_symlink():
                    out_path.unlink()
                os.symlink(os.readlink(in_path), out_path)
            else:
                skipped.append(str(rel))

    (dst / "dev").mkdir(exist_ok=True)
    if skipped:
        log(f"skipped {len(skipped)} special non-regular entries from extracted tree; base pseudo restores device nodes")


def maybe_encode_plain_asp(staging: Path) -> list[Path]:
    encoded: list[Path] = []
    for path in staging.rglob("*.asp"):
        if not path.is_file():
            continue
        data = path.read_bytes()
        lower = data.lower()
        if b"<html" in lower or b"<%" in data:
            path.write_bytes(bytes(b ^ 0xFF for b in data))
            encoded.append(path.relative_to(staging))
    return encoded


def extract_base_rootfs(base_raw: Path, work: Path) -> Path:
    _, fit, _ = g040ns_pack.read_raw_image(base_raw)
    fdt = g040ns_pack.Fdt(fit)
    out = work / "base_rootfs.squashfs"
    out.write_bytes(fdt.prop("/images/filesystem@1", "data"))
    return out


def make_device_pseudo(base_rootfs: Path, work: Path) -> Path:
    need_tool("unsquashfs")
    full = work / "base_rootfs.pseudo"
    devices = work / "device_nodes.pseudo"
    cp = run_local(["unsquashfs", "-pf", str(full), str(base_rootfs)], timeout=None)
    if cp.returncode != 0:
        die(cp.stdout.decode("utf-8", "replace"))
    keep: list[str] = []
    for line in full.read_text("utf-8", "replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        parts = line.split()
        if (
            len(parts) == 8
            and parts[1] in {"B", "C"}
            and all(part.isdigit() for part in parts[2:])
        ):
            keep.append(line)
    devices.write_text("\n".join(keep) + ("\n" if keep else ""), encoding="utf-8")
    log(f"device pseudo entries: {len(keep)}")
    return devices


def build_rootfs_from_dir(rootfs_dir: Path, base_raw: Path, work: Path, auto_encode_asp: bool) -> Path:
    need_tool("mksquashfs")
    base_rootfs = extract_base_rootfs(base_raw, work)
    device_pseudo = make_device_pseudo(base_rootfs, work)

    staging = work / "rootfs_staging"
    log(f"copy extracted rootfs into staging: {staging}")
    copy_rootfs_tree(rootfs_dir, staging)

    if auto_encode_asp:
        encoded = maybe_encode_plain_asp(staging)
        if encoded:
            ok("auto-encoded plain ASP files: " + ", ".join(str(p) for p in encoded))

    out = work / "rootfs.squashfs"
    if out.exists():
        out.unlink()
    cmd = [
        "mksquashfs",
        str(staging),
        str(out),
        "-comp",
        "lzma",
        "-b",
        "131072",
        "-no-xattrs",
        "-no-tailends",
        "-all-root",
        "-pf",
        str(device_pseudo),
    ]
    log("building SquashFS")
    cp = run_local(cmd, timeout=None)
    text = cp.stdout.decode("utf-8", "replace")
    print(text, flush=True)
    if cp.returncode != 0:
        die("mksquashfs failed")
    ok(f"built rootfs: {out} sha256={sha256_file(out)}")
    return out


def pack_raw_image(base_raw: Path, rootfs_squashfs: Path, out_raw: Path, work: Path, version: str | None) -> Path:
    log("packing HDR2/FIT raw MTD image")
    g040ns_pack.pack_image(
        base_raw=base_raw,
        rootfs=rootfs_squashfs,
        out_raw=out_raw,
        partition_size=PARTITION_SIZE,
        version=version,
        keep_tmp=work / "fit_work",
    )
    info = g040ns_pack.image_info(out_raw)
    if info["hdr_crc"] != info["computed_crc"]:
        die("HDR2 CRC mismatch after pack")
    if info["file_size"] != PARTITION_SIZE:
        die(f"bad output size: {info['file_size']} != {PARTITION_SIZE}")
    for node in ("fdt@1", "kernel@1", "filesystem@1"):
        item = info[node]
        if item["sha1"] != item["stored_sha1"]:
            die(f"FIT sha1 mismatch for {node}")
    ok(f"packed raw image: {out_raw} sha256={sha256_file(out_raw)}")
    return out_raw


def detect_active_slot(cmdline: str) -> str:
    if "root=/dev/mtdblock6" in cmdline or "bootflag=1" in cmdline:
        return "tclinux_slave"
    if "root=/dev/mtdblock3" in cmdline or "bootflag=0" in cmdline:
        return "tclinux"
    die(f"cannot detect active slot from cmdline: {cmdline}")


def inactive_slot(active: str) -> str:
    return "tclinux" if active == "tclinux_slave" else "tclinux_slave"


def slot_flag(slot: str) -> str:
    if slot == "tclinux":
        return "0"
    if slot == "tclinux_slave":
        return "1"
    die(f"bad slot: {slot}")


def expected_root_for_slot(slot: str) -> str:
    return "root=/dev/mtdblock3" if slot == "tclinux" else "root=/dev/mtdblock6"


def preflight_device(dev: SshDevice) -> tuple[str, str]:
    log("device preflight")
    out = dev.run("cat /proc/cmdline; echo __M__; cat /proc/mtd", timeout=60)
    if "__M__" not in out:
        die("unexpected preflight output")
    cmdline, mtd = out.split("__M__", 1)
    cmdline = cmdline.strip()
    if '"tclinux"' not in mtd or '"tclinux_slave"' not in mtd or '"reservearea"' not in mtd:
        die("required MTD partitions not present")
    active = detect_active_slot(cmdline)
    ok(f"active slot: {active}")
    return active, cmdline


def upload_and_verify(dev: SshDevice, image: Path, remote_tmp: str) -> str:
    remote = f"{remote_tmp.rstrip('/')}/{image.name}"
    dev.run(f"rm -f {shq(remote)} {shq(remote_tmp.rstrip('/') + '/readback_' + image.name)}", check=False, timeout=30)
    dev.upload(image, remote)
    local_sha = sha256_file(image)
    remote_sha = dev.stream_sha256(remote)
    if remote_sha != local_sha:
        die(f"upload sha256 mismatch: local={local_sha} remote={remote_sha}")
    ok(f"remote upload sha256 OK: {remote_sha}")
    return remote


def flash_and_verify(dev: SshDevice, image: Path, remote_image: str, target_slot: str, remote_tmp: str) -> None:
    local_sha = sha256_file(image)
    size = image.stat().st_size
    if size != PARTITION_SIZE:
        die(f"refusing to flash non-partition-sized image: {size}")
    log(f"flashing {target_slot}")
    dev.run(f"/userfs/bin/mtd -f write {shq(remote_image)} {size} 0 {shq(target_slot)}", timeout=None)
    ok("mtd write returned successfully")

    readback = f"{remote_tmp.rstrip('/')}/readback_{target_slot}.bin"
    dev.run(f"rm -f {shq(remote_image)} {shq(readback)}", check=False, timeout=30)
    dev.run(f"/userfs/bin/mtd readflash {shq(readback)} {size} 0 {shq(target_slot)}", timeout=None)
    remote_sha = dev.stream_sha256(readback)
    if remote_sha != local_sha:
        die(f"MTD readback sha256 mismatch: local={local_sha} remote={remote_sha}")
    ok(f"MTD readback sha256 OK: {remote_sha}")
    dev.run(f"rm -f {shq(readback)}", check=False, timeout=30)


def set_bootflag(dev: SshDevice, target_slot: str) -> None:
    # Cờ dual-image (reservearea+0x200000; '0'=main/tclinux, '1'=slave/
    # tclinux_slave) LÀ bộ chọn slot HỢP LỆ cho đường `flash imgread`
    # (g040_stock_boot); env còn có lệnh `bootflag swap`. Phân tầng: env
    # `bootmode` chọn openwrt/tftp/stock ở TẦNG TRÊN, cờ này chọn main/slave
    # BÊN TRONG nhánh imgread/stock. Lần flash trước CHƯA xác nhận được hiệu lực
    # của cờ vì đã ghi OpenWrt (ảnh HDR2 ở main chưa boot sạch qua imgread) —
    # đó không phải bằng chứng cờ hỏng. Để boot OpenWrt deterministic, phương án
    # khuyến nghị dùng `bootmode=openwrt` + FIT thô
    # (docs/g040ns-flash-tclinux-va-boot-uboot.md); cờ vẫn dùng cho imgread.
    flag = slot_flag(target_slot)
    log(f"setting bootflag for {target_slot}: {flag}")
    dev.run(
        "echo -n "
        + shq(flag)
        + " > /tmp/dual_image_boot_flag_new; "
        + "/userfs/bin/mtd writeflash /tmp/dual_image_boot_flag_new 1 2097152 reservearea; "
        + "/userfs/bin/mtd readflash /tmp/dual_image_boot_flag_after 1 2097152 reservearea",
        timeout=120,
    )
    remote_sha = dev.stream_sha256("/tmp/dual_image_boot_flag_after")
    expected = hashlib.sha256((flag.encode("ascii") + b"\xff" * 255)).hexdigest()
    if remote_sha != expected:
        warn("bootflag readback hash did not match 256-byte padded expectation; checking first byte via stream")
        data = subprocess.run(dev._ssh_base() + ["cat /tmp/dual_image_boot_flag_after"], stdout=subprocess.PIPE).stdout
        if not data or data[0:1] != flag.encode("ascii"):
            die(f"bootflag readback failed: first byte={data[0:1]!r}")
    ok("bootflag set")


def reboot_and_wait(dev: SshDevice, target_slot: str) -> None:
    log("rebooting device")
    dev.run("sync; /sbin/reboot", check=False, timeout=20, retry=False)
    expected = expected_root_for_slot(target_slot)
    ok("reboot command sent; waiting for shell")
    cmdline = dev.wait_shell(expected_cmdline=expected)
    ok(f"device booted expected slot: {cmdline}")


def build(args: argparse.Namespace) -> Path:
    base = args.base.resolve()
    rootfs_dir = args.rootfs_dir.resolve()
    work = args.work_dir.resolve()
    out = args.out.resolve()
    work.mkdir(parents=True, exist_ok=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    rootfs = build_rootfs_from_dir(rootfs_dir, base, work, args.auto_encode_asp)
    return pack_raw_image(base, rootfs, out, work, args.version)


def cmd_build(args: argparse.Namespace) -> None:
    image = build(args)
    ok(f"build complete: {image}")


def cmd_flash(args: argparse.Namespace) -> None:
    image = args.image.resolve()
    if not image.exists():
        die(f"image not found: {image}")
    if not args.host or not args.password:
        die("set G040NS_HOST/G040NS_PASSWORD or pass --host/--password explicitly")
    dev = SshDevice(args.host, args.user, args.password, args.port, args.retry_forever, args.retry_delay)
    active, _ = preflight_device(dev)
    target = args.target_slot or inactive_slot(active)
    if target == active and not args.allow_active:
        die(f"refusing to flash active slot {target}; pass --allow-active to override")
    remote = upload_and_verify(dev, image, args.remote_tmp)
    flash_and_verify(dev, image, remote, target, args.remote_tmp)
    set_bootflag(dev, target)
    if args.no_reboot:
        ok("flash complete; reboot skipped")
    else:
        reboot_and_wait(dev, target)


def cmd_build_flash(args: argparse.Namespace) -> None:
    image = build(args)
    flash_args = argparse.Namespace(**vars(args))
    flash_args.image = image
    cmd_flash(flash_args)


def cmd_status(args: argparse.Namespace) -> None:
    if not args.host or not args.password:
        die("set G040NS_HOST/G040NS_PASSWORD or pass --host/--password explicitly")
    dev = SshDevice(args.host, args.user, args.password, args.port, args.retry_forever, args.retry_delay)
    active, cmdline = preflight_device(dev)
    target = args.target_slot or inactive_slot(active)
    print()
    print(f"host:        {args.host}")
    print(f"active:      {active}")
    print(f"default dst: {target}")
    print(f"boot flag:   {slot_flag(active)}")
    print(f"cmdline:     {cmdline}")
    print()
    out = dev.run(
        "echo __PROC_MTD__; cat /proc/mtd; "
        "echo __TMP__; cat /proc/mounts | grep -E ' /tmp |/tmp/userdata|/tmp/etc/safegate' 2>&1; "
        "echo __BOOTFLAG__; /userfs/bin/mtd readflash /tmp/dual_image_boot_flag_status 1 2097152 reservearea >/tmp/mtd_bootflag_status.log 2>&1; "
        "cat /tmp/mtd_bootflag_status.log; ls -l /tmp/dual_image_boot_flag_status",
        timeout=120,
    )
    print(out)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add_build_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("--base", type=Path, required=True, help="base raw tclinux image")
        p.add_argument("--rootfs-dir", type=Path, required=True, help="modded extracted rootfs directory")
        p.add_argument("--work-dir", type=Path, required=True, help="working directory")
        p.add_argument("--out", type=Path, required=True, help="output raw MTD image")
        p.add_argument("--version", help="optional HDR2 version string")
        p.add_argument(
            "--no-auto-encode-asp",
            dest="auto_encode_asp",
            action="store_false",
            help="do not XOR-encode plain-looking .asp files in staging",
        )
        p.set_defaults(auto_encode_asp=True)

    def add_flash_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("--host", default=DEFAULT_HOST)
        p.add_argument("--port", type=int, default=22)
        p.add_argument("--user", default=DEFAULT_USER)
        p.add_argument("--password", default=DEFAULT_PASSWORD)
        p.add_argument("--remote-tmp", default=DEFAULT_REMOTE_TMP)
        p.add_argument("--target-slot", choices=["tclinux", "tclinux_slave"], help="default: inactive slot")
        p.add_argument("--allow-active", action="store_true", help="allow flashing currently active slot")
        p.add_argument("--no-reboot", action="store_true")
        p.add_argument("--retry-forever", action="store_true", help="keep retrying SSH/upload/readback forever")
        p.add_argument("--retry-delay", type=int, default=8)

    p_build = sub.add_parser("build", help="build raw MTD image from extracted rootfs")
    add_build_flags(p_build)
    p_build.set_defaults(func=cmd_build)

    p_flash = sub.add_parser("flash", help="upload/flash an already-built raw MTD image")
    p_flash.add_argument("--image", type=Path, required=True)
    add_flash_flags(p_flash)
    p_flash.set_defaults(func=cmd_flash)

    p_status = sub.add_parser("status", help="check modem slot and MTD layout")
    add_flash_flags(p_status)
    p_status.set_defaults(func=cmd_status)

    p_bf = sub.add_parser("build-flash", help="build, upload, flash, set bootflag and reboot")
    add_build_flags(p_bf)
    add_flash_flags(p_bf)
    p_bf.set_defaults(func=cmd_build_flash)

    args = parser.parse_args(argv)
    need_tool("sshpass")
    need_tool("dtc")
    args.func(args)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Fatal as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1)
