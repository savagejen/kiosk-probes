# kiosk-probes

A collection of small, self-contained test scripts for probing how a kiosk
actually behaves, so you can check a locked-down machine against what it is
supposed to allow and confirm its defenses hold.

A kiosk is meant to do one job and nothing else: no shell, no arbitrary USB
input, no traffic a bystander could read. Each probe here exercises one of
those assumptions and reports what the kiosk did, so "it looks locked down"
becomes something you measured. The probes are deliberately narrow and
readable - one behavior each, documented in full, easy to audit before you run
it.

## Scope and authorization

These are assessment tools for kiosks and networks **you own or are authorized
to test**. They read and measure; they are not built to damage, persist, or
exfiltrate. Only run them where you have permission, and redact identifying
details (hostnames, users, addresses) before sharing any output.

## What's here

The probes are grouped by the hardware that delivers them.

### `ducky/` - USB-HID input probes

DuckyScript 1.0 payloads for the classic USB Rubber Ducky, plus `duckcodec.py`,
a pure-Python encoder/decoder between DuckyScript and the `inject.bin` the Ducky
runs. The Ducky presents itself as a keyboard, so these probe what the kiosk
accepts from a plugged-in HID device: whether input is taken at all, which
shortcuts survive, and what an operator could reach from the session. See
[`ducky/README.md`](ducky/README.md) for the codec and script format.

| probe | asks |
|---|---|
| `injection-accepted` | Does the kiosk accept keystrokes from a USB-HID device at all? |
| `hotkey-filter` | Which standard Windows keyboard shortcuts still respond? |
| `cmd-reachable` | Can `cmd.exe` be opened from the Run dialog, and do basic commands run? |
| `powershell-bt-enum` | Is PowerShell reachable, and can it enumerate Bluetooth/network state? |
| `privilege-posture` | What user identity and privileges does the kiosk session hold? |
| `system-info` | What OS version, build, and patch baseline is the machine on? |
| `applocker` | What is the effective AppLocker policy actually enforcing? |
| `bluetooth-settings` | Can the Bluetooth settings page be opened from the UI? |

Each folder has the annotated `ducky-<name>.duck.txt` (purpose, test
conditions, what to observe, security context) and the compiled `inject.bin`.
Rebuild a `.bin` after editing its script:

```sh
python3 ducky/duckcodec.py encode ducky/<name>/ducky-<name>.duck.txt ducky/<name>/inject.bin
```

### `packet-squirrel/` - network-path probe

A Packet Squirrel Mark 1 capture payload plus `vpnaudit.py`, which audits the
captured traffic to prove every packet the kiosk sends is inside its VPN tunnel
- so anyone who taps the physical network sees only ciphertext. It sorts each
packet into tunnel / infrastructure / leak and fails on anything readable on
the wire. See [`packet-squirrel/README.md`](packet-squirrel/README.md).


