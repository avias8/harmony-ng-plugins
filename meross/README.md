# Meross

Local-LAN control for **Meross** Wi-Fi smart lights (RGB + tunable white 2700–6500 K, brightness) and smart plugs (`MSL*`, `MSS*`, `MOD*`, `MDL*`, `MLD*`, `MGL*`, `MOP*`, `MSG*`, `MPD*`) in Harmony-NG.

## How it works

1. **Optional one-time sign-in:** Enter your Meross email and password once in **Settings → Plugins → Meross → Setup** or directly inside the **Add Device → Choose Meross devices** picker. The plugin signs in over HTTPS using the Hub's `hub_fetch` binary (handling regional `1030` redirects automatically), fetches your shared local signing `key` and device list, and **immediately discards your email, password, and cloud token**.
2. **100% local LAN runtime:** Only the local signing `key` (mode `0600`) and UUID→name/type catalog are saved. Every command and live state poll goes straight to `http://<ip>/config` on your local network — no cloud traffic at runtime.
3. **Automatic mDNS discovery:** Resolves `_hap._tcp.local.` announcements (`meross-*-<4hex>.local.`), matching the 4-hex suffix against each device UUID, and refreshes automatically if DHCP changes a device's IP.
4. **Offline manual setup:** You can also skip cloud sign-in completely by entering a **Local Key** (or leaving it blank for unsigned local devices) and a **Manual IP address**.
5. **Hubs & sensors filtered:** Non-lighting/non-switch hardware such as `MSH*` hubs and `MS100`/`MS200`/`MS400` sensors are excluded from the device picker.

## Commands

| Command | Description |
| --- | --- |
| `PowerOn` / `PowerOff` / `PowerToggle` | Control power via `Appliance.Control.ToggleX`. |
| `Brightness` | Slider `0–100` (`0` turns off; `1–100` turns on and sets luminance). |
| `BrightnessUp` / `BrightnessDown` | Steps brightness by `brightness_step` (default `5%`) per tap and while held. |
| `White` | Tunable white slider `2700–6500 K` (mapped to Meross `temperature` `1–100`). |
| `Color` | Hue slider `0–360°` (converted to full-saturation RGB). |
| `Refresh` | Forces an immediate local `Appliance.System.All` state poll. |

## Grouping

Select multiple Meross UUIDs in the picker (stored comma-separated in `device_id`) to control a group of lights together from a single Harmony device. Commands fan out to every member, and live state aggregates power (`on` if any member is on), average luminance, and active white/color mode.

## State reporting

With `stateSource: "plugin"`, the plugin polls each device locally (`Appliance.System.All`) every 5 s (with a fast 300 ms burst for 3 s after any command) and sends `device_state` heartbeats every 25 s:

- `available`: `true` / `false`
- `power`: `"on"` / `"off"` / `"unknown"`
- `level`: `0.00–1.00` (lights only; `0` when off)
- `color_temp`: `0.000–1.000` when in White mode, else `null`
- `hue`: `0.000–1.000` when in Color mode, else `null`

## Privacy & security

- Email, password, and cloud bearer token are **never** written to disk or logged, and are zeroed in memory right after one-time setup.
- The local signing key is stored in `$HARMONY_PLUGIN_DATA/auth` with mode `0600`.
- HTTPS requests verify certificates against `/data/harmony/cacert.pem` via `hub_fetch`.
