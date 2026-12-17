# tools/

Host-side helpers for the VNPT GW040-NS.  They are read-mostly research
tools; none of them writes flash on its own except `g040ns_mtd_flash.py`
when explicitly invoked with a flash sub-command against a device.

Install requirements:

```sh
python3 -m pip install -r tools/requirements.txt
```

Run from the repository root, e.g. `python3 tools/g040ns_pack.py info ...`.

| Tool | Purpose |
|---|---|
| `g040ns_pack.py` | Inspect, extract, pack and wrap raw vendor HDR2 `tclinux`/`tclinux_slave` images.  It builds the direct-MTD format only, not the web-updater CSC trailer. |
| `g040ns_mtd_flash.py` | Build and, when told to, flash a direct-MTD image over SSH.  Host/user/password come from `G040NS_HOST`, `G040NS_USER`, `G040NS_PASSWORD` or flags; nothing is baked in.  Targets `tclinux` or `tclinux_slave`, defaulting to the inactive slot. |
| `g040ns_owrt_slot.py` | Pack or validate the old raw OpenWrt slot image (8 MiB bare FIT + 20 MiB rootfs).  This is the legacy slot format, not the Option B A/B map. |
| `g040ns_fit_audit.py` | Audit a FIT initramfs against a bootloader image: reads `loadaddr` from the CRC-protected U-Boot environment, verifies the ARM FIT and checks that the decompressed kernel runtime range does not overlap the TFTP source range.  Requires `--bootloader` pointing at a local mtd0 image. |
| `g040ns_probe.py` | Read-only hardware snapshot over SSH for the stock/vendor firmware; redacts passwords, MACs and serials before writing a `0600` report. |
| `ns_build.py` | SSH PTY helper imported by `g040ns_probe.py`; it ships with placeholder defaults and no credentials. |

## Safety

* `g040ns_mtd_flash.py` writes partitions.  Read its `--help` and the safety
  notes in [`docs/flashing.md`](../docs/flashing.md) before using it.  Never
  target `mtd0`, `reservearea`, or the BMT pool.
* `g040ns_fit_audit.py` only reads local files, but it needs a real mtd0
  image for the load address; that image is not shipped.
* `g040ns_probe.py` uses the stock firmware's PTY SSH path.  It only reads
  files and never uploads or flashes.
* These tools are for the reference board and stock firmware; the OpenWrt
  build/flash path is described in [`docs/building.md`](../docs/building.md)
  and [`docs/flashing.md`](../docs/flashing.md).
