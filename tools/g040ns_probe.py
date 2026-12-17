#!/usr/bin/env python3
"""Thu thập snapshot phần cứng 040-NS qua SSH PTY, không thay đổi modem.

Dropbear của firmware stock cần pseudo-terminal.  Công cụ này dùng nguyên lớp
``SSH`` trong ``tools/bin-cross-modem-pub/ns-cross/ns_build.py`` đã được kiểm
chứng cho 040-NS; nó không dùng SCP, không upload và không ghi flash.

Mật khẩu nhận từ biến môi trường ``G040NS_PASSWORD`` hoặc được hỏi kín.  Báo
cáo tự che mật khẩu, tên đăng nhập nhúng trong cmdline, MAC và serial.
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ns_build import SSH  # noqa: E402


PROBES = {
    "Nền tảng, bộ nhớ và MTD": """
        uname -a
        echo '--- cpuinfo ---'
        cat /proc/cpuinfo
        echo '--- memory ---'
        free
        echo '--- mtd ---'
        cat /proc/mtd
        echo '--- cmdline (sẽ được che khi lưu) ---'
        cat /proc/cmdline
    """,
    "PCIe và radio": """
        for d in /sys/bus/pci/devices/*; do
            echo "===$d==="
            for f in vendor device subsystem_vendor subsystem_device class revision irq numa_node; do
                if [ -r "$d/$f" ]; then
                    echo "-- $f"
                    cat "$d/$f"
                fi
            done
            echo '-- driver link'
            ls -ld "$d/driver" 2>/dev/null
        done
        echo '--- PCI bus ---'
        cat /proc/bus/pci/devices 2>/dev/null
    """,
    "Mạng, switch và VLAN": """
        echo '--- netdev ---'
        cat /proc/net/dev
        echo '--- bridge ---'
        brctl show 2>/dev/null
        echo '--- vlan ---'
        cat /proc/net/vlan/config 2>/dev/null
        echo '--- per netdev ---'
        for n in /sys/class/net/*; do
            echo "===$(basename "$n")==="
            for f in address operstate speed mtu ifindex type; do
                if [ -r "$n/$f" ]; then
                    echo "-- $f"
                    cat "$n/$f"
                fi
            done
        done
    """,
    "Driver và tăng tốc vendor": """
        cat /proc/modules
        echo '--- kernel log liên quan ---'
        dmesg 2>/dev/null | grep -Ei 'pcie|mt79|mt76|wifi|wireless|npu|wed|qdma|eth|switch|gpio|led|xpon|pon|sfp'
    """,
    "CPU, nhiệt và ngắt": """
        echo '--- CPU frequency ---'
        for f in /sys/devices/system/cpu/cpu*/cpufreq/{cpuinfo_cur_freq,scaling_cur_freq,scaling_min_freq,scaling_max_freq,scaling_governor}; do
            if [ -r "$f" ]; then
                echo "===$f==="
                cat "$f"
            fi
        done
        echo '--- thermal ---'
        for z in /sys/class/thermal/thermal_zone*; do
            if [ -d "$z" ]; then
                echo "===$z==="
                for f in type temp mode; do
                    [ -r "$z/$f" ] && { echo "-- $f"; cat "$z/$f"; }
                done
            fi
        done
        echo '--- interrupts ---'
        cat /proc/interrupts
    """,
    "NAND, BMT và switch": """
        echo '--- partitions ---'
        cat /proc/partitions
        echo '--- NAND/BMT log ---'
        dmesg 2>/dev/null | grep -Ei 'snand|spinand|nand|bmt|bbt|bad block|flash'
        echo '--- tc3162 flash/switch nodes ---'
        ls /proc/tc3162 2>/dev/null | grep -Ei 'flash|nand|bmt|bbt|gsw|eth|port|phy'
        for f in gsw_link_st eth_portmap eth_stats fe_default_wan_itf etherwan_use_qdma; do
            if [ -r "/proc/tc3162/$f" ]; then
                echo "===/proc/tc3162/$f==="
                cat "/proc/tc3162/$f"
            fi
        done
    """,
    "GPIO, LED và cấu hình Wi-Fi": """
        echo '--- GPIO sysfs ---'
        ls -la /sys/class/gpio 2>/dev/null
        echo '--- LED sysfs ---'
        ls -la /sys/class/leds 2>/dev/null
        echo '--- LED controller vendor ---'
        ls -la /proc/tc3162 2>/dev/null
        for f in led_def gpio_model_type led_internet led_internet_para led_wlan led_xpon reset_button wps_button; do
            if [ -r "/proc/tc3162/$f" ]; then
                echo "===/proc/tc3162/$f==="
                cat "/proc/tc3162/$f"
            fi
        done
        for f in /tmp/led.conf /etc/led.conf /userfs/led.conf; do
            if [ -r "$f" ]; then
                echo "===$f==="
                cat "$f"
            fi
        done
        echo '--- WLAN configuration directories ---'
        for p in /etc/Wireless /etc/wireless /usr/etc/Wireless /etc/config /usr/script /userfs; do
            if [ -e "$p" ]; then
                echo "===$p==="
                find "$p" -type f 2>/dev/null | grep -Ei 'eeprom|precal|mt79|mt76|wifi|wireless|rt28|rt30|rt55|profile|led|gpio' | head -300
            fi
        done
        for f in /usr/etc/Wireless/l1profile.dat /etc/Wireless/l1profile.dat; do
            if [ -r "$f" ]; then
                echo "===$f==="
                cat "$f"
            fi
        done
        for f in /usr/etc/Wireless/RT2860AP/RT2860AP.dat /usr/etc/Wireless/RT2860AP_AC/RT2860AP.dat; do
            if [ -r "$f" ]; then
                echo "===selected $f keys==="
                grep -E '^(BssidNum|Channel|CountryCode|CountryRegion|HT_BW|VHT_BW|WirelessMode|SKUenable)=' "$f"
            fi
        done
        echo '--- relevant proc nodes ---'
        find /proc -maxdepth 2 -type f 2>/dev/null | grep -Ei 'gpio|led|npu|wed|qdma|eth|switch|xpon|pon|sfp' | head -300
    """,
    "Thiết bị-tree đang chạy": """
        echo '--- compatible ---'
        tr '\\000' '\\n' </proc/device-tree/compatible 2>/dev/null
        echo '--- root node ---'
        ls -la /proc/device-tree 2>/dev/null
        echo '--- model ---'
        tr '\\000' '\\n' </proc/device-tree/model 2>/dev/null
    """,
}


SENSITIVE_FIELDS = re.compile(
    r"(?im)\b(password|passwd|username|ethaddr|serial(?:_number)?)=([^\s]+)"
)
MAC_ADDRESS = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")


def redact(text: str) -> str:
    text = SENSITIVE_FIELDS.sub(lambda match: f"{match.group(1)}=<đã-che>", text)
    return MAC_ADDRESS.sub("<mac-đã-che>", text)


def args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="địa chỉ 040-NS")
    parser.add_argument("--user", default="admin", help="tài khoản SSH")
    parser.add_argument("--password", help="không khuyến nghị: lộ trong shell history")
    parser.add_argument(
        "--directory",
        type=Path,
        default=ROOT / "live_dumps" / "g040ns_current",
        help="thư mục lưu báo cáo (mặc định: live_dumps/g040ns_current)",
    )
    return parser.parse_args()


def main() -> int:
    options = args()
    password = options.password or os.environ.get("G040NS_PASSWORD") or getpass.getpass(
        "Mật khẩu SSH 040-NS: "
    )
    destination = options.directory.resolve() / (
        "probe-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".txt"
    )
    destination.parent.mkdir(parents=True, exist_ok=True)

    client = SSH(options.host, 22, timeout=60)
    client.login(options.user, password)
    try:
        report = [
            "# Snapshot phần cứng 040-NS (chỉ đọc)",
            f"# UTC: {datetime.now(timezone.utc).isoformat()}",
            "# Các trường định danh/đăng nhập đã được che.",
            "",
        ]
        for title, command in PROBES.items():
            print(f"[*] {title}", flush=True)
            try:
                output = client.run(command, timeout=120)
            except Exception as exc:
                output = f"[lỗi probe: {exc}]"
            report.extend((f"===== {title} =====", redact(output), ""))
    finally:
        client.close()

    destination.write_text("\\n".join(report), encoding="utf-8")
    os.chmod(destination, 0o600)
    print(f"[+] Đã lưu snapshot đã che: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
