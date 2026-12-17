# Front-panel LEDs

`base-files/etc/uci-defaults/30-g040ns-leds` recreates the whole UCI LED
map on first boot, so a restored `/etc/config/system` cannot keep stale
sections.  `base-files/etc/init.d/g040ns-wlan-led` starts the WLAN LED
helper after the generic LED service.

## Map

| Name | sysfs | Trigger / owner | Meaning |
|---|---|---|---|
| `power` | `green:power` (GPIO27) | `default-on` | board powered, userspace owns it |
| `internet` | `green:wan-online` (GPIO1) | netdev `pon` | PON data path forwarding |
| `pon` | `green:status-1` (GPIO10) | netdev `omci` link | ONU registered, OMCI control channel up |
| `los` | `red:status-2` (GPIO6) | `none`, off by default | loss-of-signal; xPON driver owns optical safety |
| `lan1`-`lan4` | `mt7530-0:09`-`0c:green:lan` | netdev `lan1`-`lan4` | copper link/activity |
| `wlan2g` | `mt76-phy0` | `g040ns-wlan-led` | 2.4 GHz AP activity |
| `wlan5g` | `mt76-phy1` | `g040ns-wlan-led` | 5 GHz AP activity |

## LOS

The LOS LED is deliberately held off by default.  The xPON driver keeps
the laser gated through `BEN`, the active-high TX-disable GPIO (GPIO16)
and the EN7571 DCL; it must not depend on a userspace LED trigger to keep
the optical output safe.  The LOS indication cannot be exercised on the
reference unit without fibre.

## WLAN LEDs

mac80211's `phyXtpt` trigger counts every frame seen by the wiphy.  On
this board 2.4 GHz is both the AP and, in a Wi-Fi relay deployment, the STA
uplink that carries the WAN, so `phy0tpt` made the 2.4 GHz LED blink for
5 GHz traffic.

`g040ns-wlan-led` polls only the AP netdev counters (`phy0-ap0`,
`phy1-ap0`) and programs the hardware blink directly through the
`mt76-phy*` LED classdev.  Its threshold table mirrors
`012-mt76-faster-tpt-blink-at-high-throughput.patch`; keep the two in
sync.  The helper is the only writer of these LEDs and is respawned by
procd if it crashes.

## Re-applying the map

The uci-defaults script runs at first boot and whenever
`/etc/init.d/g040ns-leds` is invoked by the boot sequence after a reset.
To rebuild it manually, run `sh /etc/uci-defaults/30-g040ns-leds` as root
and restart the LED service.  The script only acts on
`board_name = vnpt,g040-ns`.
