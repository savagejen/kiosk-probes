#!/usr/bin/env python3
"""duckcodec - DuckyScript 1.0 <-> inject.bin for the classic USB Rubber Ducky.

Targets the original Atmel AT32UC3B / microSD Rubber Ducky with the stock
"duck" firmware and a US keyboard layout.

inject.bin format: a flat sequence of 2-byte pairs.
    (keycode, modifiers)  -> press+release one HID key with modifier mask
    (0x00,    n)          -> sleep n milliseconds (n = 0..255)

Usage:
    python3 duckcodec.py encode script.txt out/inject.bin
    python3 duckcodec.py decode in/inject.bin [script.txt]

Byte output matches Hak5's encoder.jar (2.6.x) for ordinary scripts. Where the
Java encoder is buggy this tool does the intended thing instead; see README.md.
"""

import argparse
import os
import sys

# ---------------------------------------------------------------------------
# HID tables
# ---------------------------------------------------------------------------

MOD_CTRL, MOD_SHIFT, MOD_ALT, MOD_GUI = 0x01, 0x02, 0x04, 0x08

# canonical modifier name -> (modifier bit, keycode when pressed on its own)
MODIFIERS = {
    "CTRL": (MOD_CTRL, 0xE0),
    "SHIFT": (MOD_SHIFT, 0xE1),
    "ALT": (MOD_ALT, 0xE2),
    "GUI": (MOD_GUI, 0xE3),
}
MODIFIER_ALIASES = {
    "CONTROL": "CTRL",
    "WINDOWS": "GUI",
    "COMMAND": "GUI",
    "OPTION": "ALT",
}
# order modifiers are written in when decoding
MODIFIER_ORDER = ["CTRL", "ALT", "SHIFT", "GUI"]

# canonical named key -> HID usage ID (keyboard page)
KEYS = {
    "ENTER": 0x28, "ESC": 0x29, "BACKSPACE": 0x2A, "TAB": 0x2B, "SPACE": 0x2C,
    "CAPSLOCK": 0x39,
    **{f"F{i}": 0x3A + i - 1 for i in range(1, 13)},
    "PRINTSCREEN": 0x46, "SCROLLLOCK": 0x47, "PAUSE": 0x48, "INSERT": 0x49,
    "HOME": 0x4A, "PAGEUP": 0x4B, "DELETE": 0x4C, "END": 0x4D,
    "PAGEDOWN": 0x4E, "RIGHTARROW": 0x4F, "LEFTARROW": 0x50,
    "DOWNARROW": 0x51, "UPARROW": 0x52, "NUMLOCK": 0x53,
    "MENU": 0x65, "POWER": 0x66,
    "MUTE": 0x7F, "VOLUMEUP": 0x80, "VOLUMEDOWN": 0x81,
}
KEY_ALIASES = {
    "RETURN": "ENTER", "ESCAPE": "ESC", "DEL": "DELETE", "BREAK": "PAUSE",
    "APP": "MENU",
    "UP": "UPARROW", "DOWN": "DOWNARROW", "LEFT": "LEFTARROW",
    "RIGHT": "RIGHTARROW",
    "CAPS_LOCK": "CAPSLOCK", "SCROLL_LOCK": "SCROLLLOCK", "NUM_LOCK": "NUMLOCK",
}


def _build_us_layout():
    """char -> (keycode, modifier) for a US keyboard."""
    m = {}
    for i, c in enumerate("abcdefghijklmnopqrstuvwxyz"):
        m[c] = (0x04 + i, 0)
        m[c.upper()] = (0x04 + i, MOD_SHIFT)
    for i, (plain, shifted) in enumerate(zip("1234567890", "!@#$%^&*()")):
        m[plain] = (0x1E + i, 0)
        m[shifted] = (0x1E + i, MOD_SHIFT)
    for code, plain, shifted in [
        (0x2C, " ", None), (0x2D, "-", "_"), (0x2E, "=", "+"),
        (0x2F, "[", "{"), (0x30, "]", "}"), (0x31, "\\", "|"),
        (0x33, ";", ":"), (0x34, "'", '"'), (0x35, "`", "~"),
        (0x36, ",", "<"), (0x37, ".", ">"), (0x38, "/", "?"),
    ]:
        m[plain] = (code, 0)
        if shifted:
            m[shifted] = (code, MOD_SHIFT)
    return m


US_LAYOUT = _build_us_layout()
US_LAYOUT_REV = {v: k for k, v in US_LAYOUT.items()}
KEYCODE_NAMES = {v: k for k, v in KEYS.items()}
MOD_KEYCODE_NAMES = {kc: name for name, (_, kc) in MODIFIERS.items()}


class CodecError(Exception):
    pass


# ---------------------------------------------------------------------------
# Encoder
# ---------------------------------------------------------------------------

def _delay_bytes(ms):
    out = bytearray()
    while ms > 0:
        chunk = min(ms, 255)
        out += bytes((0x00, chunk))
        ms -= chunk
    return bytes(out)


def _modifier(tok):
    name = MODIFIER_ALIASES.get(tok.upper(), tok.upper())
    return name if name in MODIFIERS else None


def _keycode(tok):
    """Resolve a key token (named key or single character) to a keycode."""
    up = tok.upper()
    up = KEY_ALIASES.get(up, up)
    if up in KEYS:
        return KEYS[up]
    if len(tok) == 1 and tok in US_LAYOUT:
        # "GUI r" / "CTRL C": the character's key, without its shift state
        return US_LAYOUT[tok][0]
    raise CodecError(f"unknown key {tok!r}")


def _tokenize_combo(line):
    toks = []
    for t in line.split():
        parts = t.split("-")
        if len(t) > 1 and len(parts) > 1 and all(_modifier(p) for p in parts):
            toks.extend(parts)          # CTRL-ALT, CTRL-SHIFT, ALT-SHIFT, ...
        else:
            toks.append(t)
    return toks


def _encode_combo(line):
    """Encode a key line such as 'ENTER', 'GUI r', 'CTRL-ALT DELETE', 'ALT'."""
    toks = _tokenize_combo(line)
    mods = []
    while toks and _modifier(toks[0]):
        mods.append(_modifier(toks.pop(0)))
    if len(toks) > 1:
        raise CodecError(f"too many keys in {line!r} (one key per line)")
    if toks:
        key = _keycode(toks[0])
    else:
        # only modifiers: the last one is the key that gets pressed
        key = MODIFIERS[mods.pop()][1]
    mask = 0
    for m in mods:
        mask |= MODIFIERS[m][0]
    return bytes((key, mask))


def _parse_int(arg, cmd):
    try:
        n = int(arg.strip())
    except (ValueError, AttributeError):
        raise CodecError(f"{cmd} needs a whole number, got {arg!r}") from None
    if n < 0:
        raise CodecError(f"{cmd} can't be negative")
    return n


def encode(text):
    """Encode DuckyScript 1.0 source text to inject.bin bytes."""
    out = bytearray()
    default_delay = 0
    last = None  # bytes of the previous command, including its default delay

    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    for lineno, raw in enumerate(text.split("\n"), 1):
        line = raw.lstrip()
        if not line.strip() or line.startswith("//"):
            continue
        cmd, _, arg = line.partition(" ")
        ucmd = cmd.upper()
        try:
            if ucmd == "REM":
                continue
            if ucmd in ("DEFAULT_DELAY", "DEFAULTDELAY"):
                default_delay = _parse_int(arg, ucmd)
                continue
            if ucmd in ("REPEAT", "REPLAY"):
                n = _parse_int(arg, ucmd)
                if last is None:
                    raise CodecError(f"{ucmd} with no previous command")
                out += last * n
                continue

            if ucmd == "DELAY":
                chunk = _delay_bytes(_parse_int(arg, "DELAY"))
            elif ucmd == "STRING":
                # everything after 'STRING ' is typed verbatim, spaces included
                chunk = bytearray()
                for ch in arg:
                    if ch not in US_LAYOUT:
                        raise CodecError(
                            f"can't type {ch!r} (U+{ord(ch):04X}) on a US layout")
                    chunk += bytes(US_LAYOUT[ch])
                chunk = bytes(chunk)
            else:
                chunk = _encode_combo(line.rstrip())
            if ucmd != "DELAY":         # DEFAULT_DELAY never follows a DELAY
                chunk += _delay_bytes(default_delay)
        except CodecError as e:
            raise CodecError(f"line {lineno}: {e}") from None
        out += chunk
        last = chunk
    return bytes(out)


# ---------------------------------------------------------------------------
# Decoder
# ---------------------------------------------------------------------------

def _combo_name(key, mask):
    """Return the DuckyScript line for (key, mask), or None if unrepresentable."""
    if mask & 0xF0:
        return None                      # right-hand modifiers: no 1.0 syntax
    if key in MOD_KEYCODE_NAMES:
        keyname = MOD_KEYCODE_NAMES[key]
        mask &= ~MODIFIERS[keyname][0]   # GUI with the GUI bit set == GUI
    elif key in KEYCODE_NAMES:
        keyname = KEYCODE_NAMES[key]
    elif (key, 0) in US_LAYOUT_REV:
        keyname = US_LAYOUT_REV[(key, 0)]
    else:
        return None
    mods = [m for m in MODIFIER_ORDER if mask & MODIFIERS[m][0]]
    if not mods:
        return keyname
    return "-".join(mods) + " " + keyname


def decode(data):
    """Decode inject.bin bytes. Returns (script_lines, warnings)."""
    lines, warnings = [], []
    text = []       # pending STRING characters
    delay = 0       # pending DELAY milliseconds
    zero_delays = 0

    def flush_text():
        if text:
            lines.append("STRING " + "".join(text))
            text.clear()

    def flush_delay():
        nonlocal delay
        if delay:
            lines.append(f"DELAY {delay}")
            delay = 0

    if len(data) % 2:
        warnings.append(f"odd file length ({len(data)} bytes); "
                        f"ignoring trailing byte 0x{data[-1]:02X}")
    for off in range(0, len(data) - 1, 2):
        key, mask = data[off], data[off + 1]
        if key == 0x00:
            flush_text()
            if mask == 0:
                zero_delays += 1
                continue
            delay += mask
            # the encoder only chains a chunk after a full 255; anything
            # shorter ends that DELAY, so split there to keep bytes identical
            if mask < 255:
                flush_delay()
            continue
        flush_delay()
        if mask in (0, MOD_SHIFT) and (key, mask) in US_LAYOUT_REV:
            text.append(US_LAYOUT_REV[(key, mask)])
            continue
        flush_text()
        name = _combo_name(key, mask)
        if name is None:
            warnings.append(f"offset 0x{off:04X}: keycode 0x{key:02X} with "
                            f"modifiers 0x{mask:02X} has no DuckyScript 1.0 name")
            name = f"REM unrepresentable keystroke 0x{key:02X} mod 0x{mask:02X}"
        lines.append(name)
    flush_text()
    flush_delay()
    if zero_delays:
        warnings.append(f"{zero_delays} zero-length delay pair(s) (00 00) "
                        f"dropped; old encoders emit these for unknown characters")
    return lines, warnings


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    p = argparse.ArgumentParser(
        description="DuckyScript 1.0 <-> inject.bin for the classic USB Rubber "
                    "Ducky (US layout).")
    sub = p.add_subparsers(dest="mode", required=True)
    e = sub.add_parser("encode", help="DuckyScript -> inject.bin")
    e.add_argument("script")
    e.add_argument("output", nargs="?", default="inject.bin")
    d = sub.add_parser("decode", help="inject.bin -> DuckyScript")
    d.add_argument("binary")
    d.add_argument("output", nargs="?",
                   help="file to write (default: print to stdout)")
    args = p.parse_args(argv)

    if args.mode == "encode":
        with open(args.script, encoding="utf-8") as f:
            src = f.read()
        try:
            data = encode(src)
        except CodecError as err:
            print(f"{args.script}: {err}", file=sys.stderr)
            return 1
        parent = os.path.dirname(args.output)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.output, "wb") as f:
            f.write(data)
        print(f"wrote {len(data)} bytes to {args.output}", file=sys.stderr)
    else:
        with open(args.binary, "rb") as f:
            data = f.read()
        lines, warnings = decode(data)
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
        out = "\n".join(lines) + ("\n" if lines else "")
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(out)
        else:
            sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
