# duckcodec

DuckyScript 1.0 <-> `inject.bin` for the **classic USB Rubber Ducky** (Atmel AT32UC3B, microSD, stock duck firmware), US keyboard layout. Pure Python 3, no dependencies.

```sh
python3 duckcodec.py encode script.txt out/inject.bin   # output defaults to ./inject.bin
python3 duckcodec.py decode in/inject.bin               # prints the script
python3 duckcodec.py decode in/inject.bin script.txt    # or writes it to a file
python3 -m unittest test_duckcodec                      # run the tests
```

## inject.bin format

The file is a flat list of 2-byte pairs:

| bytes | meaning |
|---|---|
| `KK MM` | press and release HID keycode `KK` with modifier mask `MM` (CTRL 01, SHIFT 02, ALT 04, GUI 08) |
| `00 NN` | wait `NN` ms. Longer delays are chained: `DELAY 500` -> `00 FF 00 F5` |

## Supported DuckyScript

- `REM ...` and `// ...` comments, blank lines
- `DELAY n`, `DEFAULT_DELAY n` / `DEFAULTDELAY n`
- `STRING text`: everything after `STRING ` is typed exactly, including leading and trailing spaces. Allowed characters are printable ASCII.
- `REPEAT n` / `REPLAY n`: repeats the previous command n more times
- Named keys: `ENTER` `ESC`/`ESCAPE` `BACKSPACE` `TAB` `SPACE` `CAPSLOCK` `F1`-`F12` `PRINTSCREEN` `SCROLLLOCK` `PAUSE`/`BREAK` `INSERT` `HOME` `PAGEUP` `PAGEDOWN` `DELETE`/`DEL` `END` `UP`/`UPARROW` (also DOWN, LEFT, RIGHT) `NUMLOCK` `MENU`/`APP` `POWER` `MUTE` `VOLUMEUP` `VOLUMEDOWN`
- Modifiers: `CTRL`/`CONTROL`, `SHIFT`, `ALT`/`OPTION`, `GUI`/`WINDOWS`/`COMMAND`. Use them alone, with one key (`GUI r`, `ALT F4`), or combined with hyphens or spaces (`CTRL-ALT DELETE`, `CTRL SHIFT ESC`, `ALT-SHIFT`).

Command names are case-insensitive. Unknown keys, unsupported characters and malformed numbers stop the encode with an error that gives the line number. Nothing is skipped silently.

## Compatibility with Hak5 `encoder.jar` (2.6.x)

For ordinary scripts the output is byte-identical to `encoder.jar`. The differences below are all fixes for bugs in the Java encoder:

| input | encoder.jar | duckcodec |
|---|---|---|
| `GUI` on its own | `08 00`, which types **e** | `E3 00` (left GUI key) |
| `CTRL ALT DELETE` (spaces) | CTRL + **a** (uses the first letter of "ALT DELETE") | CTRL+ALT+DELETE |
| `MENU` | `76` (Keyboard Menu, ignored by Windows) | `65` (Application/context menu, same as `APP`) |
| `COMMAND-OPTION x` | crashes on that line | GUI+ALT+x |
| unknown key / character | first letter, or `00` | error |
| `REPEAT` after a `REM` or blank line | repeats the comment, so does nothing | repeats the last real command |
| `REPEAT` with `DEFAULT_DELAY` | one default delay after all repeats | one default delay after each repeat |
| single-character line, e.g. `a` | ignored | types it |

## Decoding notes

- Typeable characters (unshifted or with SHIFT) are combined into `STRING` lines.
- Delays come back as explicit `DELAY` lines. `DEFAULT_DELAY` is not reconstructed.
- Decoding and then re-encoding gives the same bytes for any file this tool or `encoder.jar` produced. One exception: `E3 08` (GUI with its own bit set) decodes to `GUI` and re-encodes as `E3 00`. Both do the same thing on the target.
- Pairs that DuckyScript 1.0 can't express are written out as `REM` lines and reported as warnings on stderr. These include right-hand modifiers and unknown keycodes.
- An odd trailing byte, or `00 00` pairs (old encoders emit these for unknown characters), also gets a warning.
