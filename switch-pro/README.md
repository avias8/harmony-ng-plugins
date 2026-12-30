# Nintendo Switch / Switch 2 (Pro Controller) (`switch-pro`)

Control a Nintendo Switch or Nintendo Switch 2 over Classic Bluetooth. The Hub pairs with the
console as a Switch Pro Controller (pairing profile `switch`, VID `0x057E`, PID `0x2009`) and sends
full D-pad, face, shoulder, trigger, stick click, Plus/Minus, Home, Capture, and Sleep
(`Home` hold 1200 ms → `A`) commands.

This plugin is data only (`"platform": "any"`): the archive holds `manifest.json` and nothing
else. Its `output_definition` declares the `bluetooth-switch-v1` transport, and its commands use
`SWITCH:<name>` key codes handled directly by `hub_btstack`. No daemon process runs.

## Pairing

1. Install this plugin and add a **Nintendo Switch Pro Controller** device.
2. On the Switch or Switch 2: open **Controllers → Change Grip/Order**.
3. Pair the Hub under **Bluetooth** with the **switch** profile (`POST /api/bt-pairing` with
   `{"enable": true, "profile": "switch", "targetDev": "<device_id>"}`).
4. On Switch 2, include your **`switch2-wake`** device in the same activity so **PowerOn / Wake**
   sends the BLE wake advertisement while **`switch-pro`** provides full navigation and **Sleep /
   PowerOff**.
