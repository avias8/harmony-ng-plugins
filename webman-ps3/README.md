# PS3 with webMAN MOD (`webman-ps3`)

Power off, restart and drive PlayStation 3 consoles that run [webMAN MOD](https://github.com/aldostools/webMAN-MOD)
(custom firmware) over the network. One Hub device can hold many consoles: a command goes to all of
them at once, or to a group, a number or one address. No Bluetooth: the PS3 has no infrared, and
its Bluetooth menu sequence (PS button, Turn Off System, confirm) is slow and fails when a step is
late.

Status: tried on a real console on a Harmony-NG Hub 4.1.9 (v4-time64) with webMAN MOD 1.47.48s on
4.93 CEX (Cobra 8.5): Find PS3s, on-screen popups, the *on* state and `PowerOff` with Gran Turismo 6
running, both from the device and from an activity's power-off steps. Only checked against fake webMAN servers (`test_webman_ps3.py`): several consoles and groups,
`Restart`, `PowerOffForce`, the pad keys, admin mode and v4 Hubs.

## Set up

1. On each PS3: load webMAN MOD (its web server answers on port 80: open `http://<PS3 IP>/` in a
   browser to check). Give the consoles fixed addresses in your router.
2. Install the plugin, add a device **PS3 (webMAN MOD)**, and press **Find PS3s** with the consoles
   on: the Hub scans its own /24 network for webMAN. Where the screen shows a list, tick the consoles
   this device controls and save; a saved console that did not answer stays ticked. Where it does
   not, **PS3 addresses** is filled with every console found. You can always type addresses.
3. Optional groups: `left=192.168.1.31, 192.168.1.32; right=192.168.1.33`. A group runs from
   `name=` to the next `;`.
4. Optional: set **State source** to *plugin* on the device: every 15 s the plugin checks which
   consoles answer, and the device reads *on* while any does, with "2 of 3 on" as its app.

## Turn them off from an activity

Put `PowerOff` in the activity's **power-off steps**. This matters when the Hub is also paired with a
PS3 over Bluetooth (the `ps3` plugin): while an activity is on, the Hub reconnects a dropped
Bluetooth link, and that wakes the console about 30 seconds after you shut it down. Ending the
activity closes the link on purpose, so the console stays off. Tried both ways on a real PS3.

## Commands

| Command | What webMAN gets |
|---|---|
| `PowerOff` (`Shutdown`) | `/shutdown.ps3`: the system software's shutdown, as Turn Off System in the PS menu (a running game is closed first) |
| `PowerOffForce` | `/shutdown.ps3?off`: the system power-off call, for a console a game keeps on. The game gets no chance to save |
| `Restart` (`Reboot`) | `/restart.ps3` |
| `ExitToXMB` (`Exit`) | `/xmb.ps3$exit` (quit the game) |
| `Info`, `Beep` | `/popup.ps3` (system info on screen), `/beep.ps3?1` |
| `Eject`, `Insert` | `/eject.ps3`, `/insert.ps3` |
| `PS` (`Home`), `Cross`, `Circle`, `Square`, `Triangle`, `Start`, `SelectButton`, `L1`-`L3`, `R1`-`R3` | `/pad.ps3?<button>` (webMAN's virtual pad) |
| `Select` (`OK`), `Back` | `/pad.ps3?accept`, `/pad.ps3?cancel` (follow the console's X/O setting) |
| `DirectionUp`... (`Up`...) | `/pad.ps3?up`...; a held key repeats |
| `Popup:<text>` | `/popup.ps3?<text>` (a message on screen) |
| `/<anything>` | that web command as written, e.g. `/pad.ps3?cross\|1\|cross` ([list](https://github.com/aldostools/webMAN-MOD/wiki/Web-Commands)) |

Add `@<target>` to any of them, as the command's keyCode (`PLUGIN:webman-ps3:PowerOff@left`):

- `@left`: the consoles of group `left`;
- `@2`: the second console of the list;
- `@192.168.1.33`: that console.

Without a target the command goes to every console of the device. The requests run in parallel,
each waits at most 2 s, so a console that is already off does not delay the others. `PowerOff`
counts a console that does not answer as done (it is off); other commands report it.

The PS3 cannot be woken over the network (no Wake-on-LAN). Turn it on with the `ps3` plugin
(Bluetooth) or by hand.

## webMAN's admin mode

With webMAN's restricted mode on (setup: the L2+R2+TRIANGLE admin combo), it refuses shutdown and
restart from the network (HTTP 400). Put webMAN's password in **webMAN admin password**: a refused
request is sent once more with `pwd=<password>`. Without the restricted mode leave it empty.

## Built-in HTTP devices instead

One console needs no plugin: a Hub **HTTP** device (docs/API.md 3.9) with the PS3's address, port 80
and a command with path `/shutdown.ps3` does the same. This plugin adds one device for many
consoles, parallel sends, groups and targets, Find PS3s and the on/off count.
