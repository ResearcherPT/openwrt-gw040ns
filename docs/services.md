# Optional services

The base image does not include these packages.  They were installed with
`apk` on the reference unit's slot A overlay; slot B remains the minimal
image.  Configuration is per-deployment and is not baked into the image.

## Tor guard and DNS split

Packages: `tor`, `tor-hs`, `luci-app-tor`.

* `base-files/etc/tor/torrc.g040ns` is included through
  `tor.conf.tail_include`.  It sets:
  * `SocksPort 127.0.0.1:9050`
  * `TransPort 192.168.1.1:9040`
  * `DNSPort 127.0.0.1:5353`
  * `ControlPort 127.0.0.1:9051` with cookie authentication
  * `VirtualAddrNetworkIPv4 10.192.0.0/10` with `.onion,.exit` automap
* `base-files/etc/uci-defaults/35-g040ns-tor` creates the `tor.conf`
  section, defaults `source_networks` to `lan`, fail-open, and points
  dnsmasq at `/etc/g040ns-dns-servers` with `/onion/127.0.0.1#5353`,
  `noresolv=1`, `strictorder=1`, `rebind_protection=1`,
  `rebind_domain=onion` and `filter_aaaa=1`.
* `base-files/usr/libexec/g040ns-tor-guard` owns
  `/etc/g040ns-dns-servers`.  It checks Tor readiness through the control
  port and switches the dnsmasq upstream list between Tor DNSPort and the
  WAN DNS servers.

Important behaviour on the reference unit:

* Tor routing was left **off** (`tor.conf.enabled=0`) while the Tor daemon
  kept running and had a circuit established.
* While routing is off, `.onion` must return `NXDOMAIN`; `.onion` DNS must
  not answer if Tor routing is disabled.  Do not re-enable Tor on the
  user's behalf.
* LAN clients use AdGuard Home directly on port 53 (below), so the guard's
  dnsmasq path is the `.lan`/PTR resolver and the fallback chain.

## AdGuard Home

Packages: `adguardhome`, `luci-app-adguardhome`.

Reference deployment:

* AdGuard Home listens directly on port `53` so it sees real LAN client
  addresses instead of `127.0.0.1`.
* The web UI is on port `36` (`http://192.168.1.1:36`).  Preserve that UI
  port and the existing filter configuration when changing DNS settings.
* Upstreams: `1.1.1.1`, `8.8.8.8`, and `[/lan/]127.0.0.1:5354` for `.lan`
  and local PTR resolution.
* dnsmasq listens on `127.0.0.1:5354` and serves DHCP plus `.lan`/PTR for
  AdGuard Home.

Avoid binding both AdGuard Home and dnsmasq to port 53; that conflict is
why dnsmasq was moved to loopback port 5354.

## Statistics and temperature

Packages: `luci-app-statistics`, `collectd`, `collectd-mod-thermal`,
`collectd-mod-sensors`, `lm-sensors`, `rrdtool1`.

* UCI plugin config is in `/etc/config/luci_statistics`; thermal and
  sensors plugins were enabled and RRD files were generated.
* RRD output is kept under `/tmp/rrd` so graphing does not wear the flash.
  It is therefore cleared on reboot.
* Graphs are under LuCI **System -> Statistics -> Graphs**.
* Reference readings: CPU thermal zone about 75 C and MT7915 PHY0/PHY1
  about 67 C.
* The package set was installed after the last reference reboot; the rc.d
  symlinks and UCI config exist, but autostart after reboot had not been
  re-tested at the time of writing.

## Credential hygiene

Do not commit `/etc/config/wireless`, `/etc/adguardhome/adguardhome.yaml`,
Tor state, PPPoE credentials, GPON identity files, or backups containing
them.  The backup directory and `.g040ns-private/` are private material.
