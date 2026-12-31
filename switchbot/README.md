# SwitchBot Plugin

Controls SwitchBot devices over the SwitchBot Cloud OpenAPI v1.1 (no Home Assistant needed):
- **Curtains** (Curtain, Curtain 3) and **Roller Shades**: `0–100%` open slider, `Open`, `Close`,
  `Pause`, `PositionUp` / `PositionDown`, presets (`Position25` / `Position50` / `Position75`),
  `QuietOpen` / `QuietClose`, `FastOpen` / `FastClose`, and `Mode` (`Default`, `Performance`,
  `QuietDrift`). Supports grouping multiple curtains on one Hub device via comma-separated IDs.
- **Blind Tilt**: `fullyOpen`, `closeDown`, and `setPosition`.
- **Hub IR appliances** (e.g., fans): `PowerOn`, `PowerOff`, `FanLow`, `FanMedium`, `FanHigh`,
  `FanSwing`, plus `Ir:<command>` and `Custom:<command>`.
- **Scenes**: `scene:<sceneId>` or `Scene:<sceneId>`.
- **Locks & Switches**: `Lock`, opt-in `Unlock` (`allow_unlock`), `PowerOn`, `PowerOff`, `Toggle`.

Uses the Hub's `hub_fetch` TLS client (verified against `/data/harmony/cacert.pem`) and shared
`libbearssl.so.0` for HMAC-SHA256 v1.1 signing. Credentials are stored with mode `0600` under
`/data/harmony/plugin-data/switchbot/auth` and never written to logs.

## Setup

1. In the SwitchBot mobile app: **Profile > Preferences > About > tap App Version 10 times >
   Developer Options** to copy your **OpenAPI Token** and **Secret**.
2. In Harmony-NG: **Device Studio > Add Device > SwitchBot Device**.
3. Paste `token` and `secret`, save, then click **Discover** to list all devices, Hub IR
   appliances, and scenes with their IDs.
4. Set `device_id` (a single ID, a BLE MAC like `D4:8B:5F:84:E0:C2`, comma-separated IDs for a
   grouped curtain such as `id1,id2`, or `scene:<sceneId>`). Extra SwitchBot devices can leave
   `token` and `secret` blank once saved.
5. Set **State source** to the plugin (`"stateSource": "plugin"`) to report live position, mode,
   availability, and lock/switch power to the Hub and touchscreen remotes.

| Field | Default | Description |
|---|---|---|
| `token` | | SwitchBot OpenAPI Token (optional on extra devices once saved) |
| `secret` | | SwitchBot OpenAPI Secret (optional on extra devices once saved) |
| `device_id` | | SwitchBot device ID / BLE MAC, comma-separated IDs for groups, or `scene:<id>` |
| `device_kind` | `auto` | `auto`, `curtain`, `blind_tilt`, `roller_shade`, `ir`, `scene`, `lock`, or `switch` |
| `mode` | `ff` | `ff` (`Default`), `0` (`Performance`), or `1` (`QuietDrift`) |
| `position_step` | `10` | Percent step (1–100) for `PositionUp` / `PositionDown` |
| `invert_position` | `false` | Flip `0=closed / 100=open` mapping if a track is calibrated reversed |
| `poll_interval_s` | `180` | Idle status poll interval in seconds (30–3600; 0 disables polling) |
| `allow_unlock` | `false` | Enable `Unlock` (and lock `PowerOff`/`Close`) on SwitchBot Locks |

## Commands

| Command | Action |
|---|---|
| `Open` / `Close` / `Pause` | Move cover to 100% open / 0% closed using active mode, or stop (maps to `turnOn`/`turnOff` on IR/switches and `lock`/opt-in `unlock` on locks) |
| `Position` | Slider (`0–100%` open, `stateField: "level"`). Maps to SwitchBot OpenAPI (`0=open, 100=closed`) unless `invert_position` is set |
| `PositionUp` / `PositionDown` | Step open percentage by `position_step` (repeatable while held) |
| `Mode` | Select (`Default`, `Performance`, `QuietDrift`, `stateField: "mode"`) |
| `PowerOn` / `PowerOff` | Same as `Open`/`Close` for covers; `turnOn`/`turnOff` for IR and switches |
| `Position25` / `Position50` / `Position75` | Optional preset percentages |
| `QuietOpen` / `QuietClose` | Force `QuietDrift` (`mode=1`) open/close |
| `FastOpen` / `FastClose` | Force `Performance` (`mode=0`) open/close |
| `Toggle` | Toggle cover (open/closed around 50%), switch, or Bot (`press`) |
| `Lock` / `Unlock` | Lock or (when `allow_unlock` is `true`) unlock a SwitchBot Lock |
| `RunScene` / `Scene:<id>` | Execute a SwitchBot scene |
| `Refresh` | Schedule an immediate status poll for pollable targets |
| `FanLow` / `FanMedium` / `FanHigh` / `FanSwing` | Hub IR fan commands |
| `Ir:<cmd>` / `Custom:<cmd>` | Send any SwitchBot command or customized IR button name |

## Polarity & Quota Notes

- SwitchBot OpenAPI v1.1 uses `slidePosition: 0` for **fully open** and `100` for **fully
  closed**. Harmony-NG `cover` `level` uses `0.0` for **closed** and `1.0` for **open**. The
  plugin converts automatically (`switchbot_pos = 100 - harmony_pct`).
- SwitchBot enforces **10,000 requests/day** per account. The plugin skips background polling for
  IR remotes and scenes, defaults to 180 s idle polling (about 480 requests/day per curtain), uses
  short burst polling for ~18 s after a curtain move (stopping early once `moving` is `false`), and
  stops background polling above 8,500 requests/day (hard stop at 9,000) with exponential backoff on
  HTTP 429 / statusCode 190.

## Requirements

Requires a Hub with capability `plugin_controls` (4.1.9+) and `/data/harmony/bin/hub_fetch` +
`/data/harmony/lib/libbearssl.so.0` + `/data/harmony/cacert.pem`.

## Test

```bash
PLUGINS=switchbot BEARSSL_DIR=/path/to/bearssl bash scripts/run_host_tests.sh
```
