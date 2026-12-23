# PS3 Blu-ray remote (`ps3-bd-remote`)

Use a Sony PS3 Blu-ray remote (the PlayStation 3's Bluetooth remote) as a Harmony Hub input.

This is a data-only remote plugin: the archive holds `manifest.json` and nothing else. There is no
program, so it runs on every Hub platform (`"platform": "any"`). It is also the example to copy for
another remote: see [Make a plugin for another remote](#make-a-plugin-for-another-remote).

## Use it

1. Install it from the marketplace.
2. Pair the handset under **Remotes** (or `POST /api/bt-classic-input {"action":"pair"}`), holding
   START + ENTER until its light blinks.
3. Start an activity and press a key.

Nothing has to be mapped. In the running activity a key goes to:

| The activity has | The keys do |
|---|---|
| a PlayStation 3 from the [`ps3`](../ps3/) plugin | exactly what they do on the console, every key |
| a Harmony remote that already controls it | what the Harmony remote's key of that name does |
| anything else | the matching command of the player or box, for example Circle is Back on an Apple TV |

With no activity running they do nothing. The handset has no volume keys.

To change a key, bind `classic:<button>` in the Bluetooth remote map, for one activity or for all
(harmony-ng `docs/API.md` 6.2b). Your binding always wins, and `{}` keeps a key silent.

Harmony-NG firmware before the change that made the Hub firmware generic carried a built-in copy
of this plugin and installed it on first boot. A Hub updated from such firmware keeps that copy as
an ordinary installed plugin; an update from this catalog replaces it in place.

## Make a plugin for another remote

A Classic Bluetooth remote that sends one key code per report needs only a manifest. Copy this folder
and change `remote_definition`. All fields are in harmony-ng `docs/PLUGINS.md`, "Remote input plugins".

| Field | What to put there |
|---|---|
| `transport` | `classic-hid-input-v1` |
| `pairing` | how the Hub finds the remote: its class of device (`cod`), `inquiry` (`limited` or `general`) and its `pin`, if it asks for one |
| `pairing_hint` | which keys to hold, in the words people read while pairing |
| `report` | where the key code and the pressed state are in the remote's report |
| `buttons` | each key code (two hex digits) and the button's name. Names stay: saved maps use them |
| `default_bindings` | the default layout, see below |
| `code_space` | only when the codes are a console's own, so they can be passed through. Leave it out otherwise |
| `mapper` | the photo's SHA-256, labels and the button positions for the apps' mapping screen |

### The default layout

`default_bindings` is what makes a remote work in an activity before anyone maps it. For each button,
list the commands it stands for, the best first:

```json
"default_bindings": {
  "up": ["DirectionUp", "Up"],
  "back": ["Circle", "Back", "Return", "Exit"],
  "play": ["Play", "PlayPause"],
  "1": ["Number1", "1"]
}
```

The Hub sends the first one that the running activity's device has. So:

- Use the names devices have (`DirectionUp`, `Select`, `Menu`, `VolumeUp`), then the usual other names.
- Put a console's own name first (`Circle`), so a PlayStation gets the exact key and other devices the
  next name.
- Name no activity, device or brand.
- Leave out a button with no obvious meaning, and Power.

`scripts/check_bd_plugins.py` checks the layout in the host tests.

### Button positions

`remote_definition.mapper.layout` holds the handset's button positions (`width`, `height`,
`hotspots`: pixel centres on the photo whose SHA-256 is `remote_definition.mapper.image`), so an
app can draw the button-mapping screen from the manifest the Hub reports. Keep every button in
`buttons` in `layout.hotspots`.
