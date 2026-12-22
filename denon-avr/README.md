# Denon / Marantz AV Receiver (`denon-avr`)

Two-way local network control, Wake-on-LAN, and SSDP auto-discovery for **Denon** and **Marantz** AV receivers (2012–2026) over persistent Telnet (TCP port `23`) with transparent HTTP XML fallback (port `8080` / `80`).

## Supported Models
> **Fake-device E2E tested** (not yet verified on physical Denon/Marantz hardware — run `./bin/denon_avr --discover 3000` or `--probe <ip>` and open an issue with the output to confirm your model!).

- **Denon:** `AVR-S` series (`S540BT`..`S970H` with LAN), `AVR-X` series (`X1000`..`X8500HA`), `AVC-X` series (`X3700H`..`A1H`), `DRA-800H` / `DRA-900H`
- **Marantz:** `NR` series (`NR1504`..`NR1711`), `SR` series (`SR5008`..`SR8015`), `Cinema` series (`Cinema 70s`..`Cinema 30`), `AV` processors (`AV7702`..`AV10`)

## Receiver Prerequisite
- Enable **Network → Network Control → Always On** so the receiver stays reachable in standby for network `PowerOn`.
- **Single Telnet slot:** Denon/Marantz receivers accept only **one concurrent Telnet client** on port `23`. Running `denon-avr` in default (`auto`) mode will occupy that slot and lock out Home Assistant's `denonavr` integration or raw TCP tools on port `23`. If you share the receiver with another integration, set `"transport": "http"` in device config so `denon-avr` uses only the HTTP XML API (`8080` / `80`) and leaves Telnet free.

## Features
- **Push-based live `device_state`:** Streams loopback `GET /api/inventory` (`HTTP/1.0`, no total response size cap, string-aware `inputs` parsing), reports **only** devices with `"stateSource": "plugin"` (never ad-hoc command-only devices), and delivers instant Telnet updates (`PW`, `ZM`, `Z2`, `Z3`, `MV`, `MVMAX`, `MU`, `SI`, `MS`) including half-dB volume resolution (`MV455` = `45.5`) while respecting the Hub's ≥1.1 s rate limit.
- **Safe multi-zone power:** Zone 1 `PowerOff` sends `ZMOFF` (turns off Main Zone without killing Zone 2/3 listeners), and Zone 1 `PowerOn` sends `PWON` + `ZMON`. Use `SystemStandby` (`PWSTANDBY`) to power off all zones.
- **Proportional `0–100%` volume slider:** Maps `0–100%` linearly onto `0..(MVMAX/10)` (e.g. `50%` → `MV40` when `MVMAX 80`).
- **HTTP XML fallback:** Automatic fallback to port `8080` (2016+) and port `80` (2012–2015) with offline backoff when Telnet is refused or `"transport": "http"` is set.
- **Multi-zone:** `zone` = `1` (Main), `2`, or `3`.
- **Wake-on-LAN:** Auto-learns MAC from ARP (`mac-<host>`) and wakes unreachable receivers on `PowerOn` (or explicit `WakeOnLan`).
- **Auto-discovery & probing:**
  - `./bin/denon_avr --discover [wait_ms]`
  - `./bin/denon_avr --probe <ip> [port] [zone] [http_port]` (state, and the receiver's names of its inputs)
- **HTTP state on models from 2016 on:** where the zone status XML is missing, power, volume, mute and input are read with `POST /goform/AppCommand.xml`.

## Input names
An input renamed on the receiver (**Inputs → Source Rename**) is reported under that name: with `Media Player` renamed to `Apple`, the state says `"input": "Apple"`. The names are read with `GetRenameSource` (`AppCommand.xml`) and read again every 10 minutes. A receiver that does not answer it keeps the command names (`InputMediaPlayer`).

When the device has an input list on the Hub, the Hub takes only names of that list, so the plugin reports the entry whose command selects the input, else the entry with the receiver's name; no input when there is neither. The plugin cannot rename the Hub's commands or fill the input list: to show `Apple` on a button, enter it in the device's **Inputs** with the command `InputMediaPlayer`.

## Commands
| Group | Commands |
|---|---|
| Power | `PowerOn` `PowerOff` `PowerToggle` `SystemStandby` `MainZoneOn` `MainZoneOff` `WakeOnLan` `Sleep30` `Sleep60` `Sleep90` `Sleep120` `SleepOff` |
| Volume | `VolumeUp` `VolumeDown` (repeat while held) `Volume` (0–100 %) `MuteOn` `MuteOff` `MuteToggle` |
| Inputs | `InputTV` `InputBluRay` `InputDVD` `InputGame` `InputMediaPlayer` `InputCable` `InputAux1`–`InputAux7` `InputCD` `InputPhono` `InputTuner` `InputBluetooth` `InputNetwork` (`InputHEOS`) `InputUSB` `Input8K` `InputInternetRadio` `InputMediaServer` `InputSpotify` `InputPandora` `InputHDRadio` `InputSiriusXM` `InputFavorites`, or `Input:<CODE>` |
| Sound modes | `SoundMovie` `SoundMusic` `SoundGame` `SoundStereo` `SoundDirect` `SoundPureDirect` `SoundAuto` `SoundMultiChStereo` `SoundDolby` `SoundDTS` `SoundAuro3D` `SoundVirtual` `SoundMatrix` `SoundRockArena` `SoundJazzClub` `SoundMonoMovie` `SoundVideoGame` `SoundModeNext` `SoundModePrevious`, or `SoundMode:<CODE>` |
| Menu | `Menu` (`Setup`) `SetupOff` `DirectionUp` `DirectionDown` `DirectionLeft` `DirectionRight` (repeat while held) `Select` (`Enter`) `Back` (`Return`) `Options` `Info` `ChannelLevel` |
| Presets | `QuickSelect1`–`QuickSelect5` (Denon) `SmartSelect1`–`SmartSelect4` (Marantz) |
| Tone and Audyssey | `BassUp` `BassDown` `TrebleUp` `TrebleDown` `ToneControlOn` `ToneControlOff` `SubwooferUp` `SubwooferDown` `DialogLevelUp` `DialogLevelDown` `CinemaEQOn` `CinemaEQOff` `DynamicEQOn` `DynamicEQOff` `DynamicVolumeHeavy` `DynamicVolumeMedium` `DynamicVolumeLight` `DynamicVolumeOff` |
| Playback (network, USB) | `Play` `Pause` `Stop` `NextTrack` `PreviousTrack` |
| Tuner | `TunerPresetUp` `TunerPresetDown` `TunerUp` `TunerDown` |
| Other | `EcoOn` `EcoAuto` `EcoOff` `AllZoneStereoOn` `AllZoneStereoOff` `HDMIOutAuto` `HDMIOut1` `HDMIOut2` `Dimmer` |
| Anything else | `Raw:<CMD>`, e.g. `Raw:PSDEH LOW` |

With `zone` 2 or 3, power, volume, mute, inputs, quick selects and sleep act on that zone; the rest acts on the main zone. The codes are those of Denon's AVR control protocol (AVR-X2000/E400 and AVR-Xx100 editions). Which of them a model takes depends on the model: it ignores the others, and the plugin still answers ok.

## Testing
```sh
gcc -Wall -Werror -Wno-unused-function -I../common test_denon_avr.c -o /tmp/denon_selfcheck
/tmp/denon_selfcheck
gcc -Wall -Werror -Wno-stringop-truncation -I../common -DHUB_API_PORT=18089 -DINVENTORY_MS=400 -DREPORT_MIN_GAP_MS=200 -DREPORT_SETTLE_MS=50 \
    -DHTTP_POLL_ACTIVE_MS=300 -DHTTP_POLL_IDLE_MS=1000 -DCMD_ONLY_IDLE_MS=400 -DNAMES_MS=500 -DNAMES_RETRY_MS=300 denon_avr.c -o /tmp/denon_avr
python3 test_fake_denon.py /tmp/denon_avr
```
