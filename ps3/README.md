# PlayStation 3 (BD remote) (`ps3`)

Control a PlayStation 3 over Bluetooth. The Hub pairs with the console as Sony's BD Remote
Control (pairing profile `ps3`) and sends its keys, holds included. The plugin is data only: the
archive holds `manifest.json` and nothing else (`"platform": "any"`). Its `output_definition`
names the transport (`bluetooth-bd-v1`), and its device's commands are that transport's key codes
(`PS3:<hex>`). The Hub's own Bluetooth stack sends them; no program runs.

1. Install the plugin from the marketplace and add a device from it.
2. On the PS3: **Settings > Accessory Settings > Manage Bluetooth Devices > Register New Device**,
   then pair the Hub under **Bluetooth** as a PS3 remote.
3. Use the commands (PS, DirectionUp, Select, Circle, Triangle, Play...) in activities like any
   device's.

## With the PS3 Blu-ray remote plugin

`ps3-bd-remote` declares that its key codes are the BD Remote's (`"code_space": "ps3-bd"`), the codes
the Hub sends to the console. While an activity with the PS3 device runs, each of its keys that nobody
mapped goes to the console as its own code, holds included, with nothing to set up (harmony-ng
`docs/API.md` 6.2d). A `"classic:*"` binding (6.2c) does the same in an activity without the PS3
device. `scripts/check_bd_plugins.py` checks that this plugin has a command for every code of such an
input plugin.
