#!/usr/bin/env python3
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)  # the ducky/ folder, where duckcodec.py lives
sys.path.insert(0, ROOT)

from duckcodec import CodecError, US_LAYOUT, decode, encode  # noqa: E402


def b(*xs):
    return bytes(xs)

# tests are commented with if / when / then style comments

class EncodeBytes(unittest.TestCase):
    """Byte expectations taken from encoder.jar 2.6.x behaviour."""

    # given: a script types a short mixed-case string with punctuation
    # when: it is encoded
    # then: each character becomes a (keycode, modifier) pair, with SHIFT for
    #       uppercase and shifted symbols
    def test_string(self):
        self.assertEqual(encode("STRING Hi!"),
                         b(0x0B, 0x02, 0x0C, 0x00, 0x1E, 0x02))

    # given: a STRING has extra spaces after the command and at the end
    # when: it is encoded
    # then: every one of those spaces is typed, none are trimmed
    def test_string_keeps_spaces(self):
        self.assertEqual(encode("STRING  a "), b(0x2C, 0, 0x04, 0, 0x2C, 0))

    # given: a DELAY is longer than 255 ms, exactly 255 ms, or 0 ms
    # when: it is encoded
    # then: it is split into sleep pairs of at most 255 ms, and a zero delay
    #       produces no bytes
    def test_delay_chunks(self):
        self.assertEqual(encode("DELAY 500"), b(0, 255, 0, 245))
        self.assertEqual(encode("DELAY 255"), b(0, 255))
        self.assertEqual(encode("DELAY 0"), b())

    # given: a script presses GUI r, either as "GUI r" or "WINDOWS R"
    # when: it is encoded
    # then: both give the same 'r' keycode with the GUI modifier, ignoring the
    #       alias and letter case
    def test_gui_r(self):
        self.assertEqual(encode("GUI r"), b(0x15, 0x08))
        self.assertEqual(encode("WINDOWS R"), b(0x15, 0x08))

    # given: a script uses named keys and their aliases (DOWN, ESCAPE, APP, ...)
    # when: it is encoded
    # then: each one maps to the correct HID keycode with no modifier
    def test_named_keys(self):
        self.assertEqual(encode("ENTER"), b(0x28, 0))
        self.assertEqual(encode("DOWNARROW\nDOWN"), b(0x51, 0, 0x51, 0))
        self.assertEqual(encode("ESCAPE"), b(0x29, 0))
        self.assertEqual(encode("F12"), b(0x45, 0))
        self.assertEqual(encode("MENU\nAPP"), b(0x65, 0, 0x65, 0))

    # given: a script combines modifiers with a key, joined by '-' or by spaces
    # when: it is encoded
    # then: the modifier bits are OR'd together on the key's single pair, and
    #       a modifier-only combo presses the last modifier as the key
    def test_modifier_combos(self):
        self.assertEqual(encode("CTRL-ALT DELETE"), b(0x4C, 0x05))
        self.assertEqual(encode("CTRL ALT DELETE"), b(0x4C, 0x05))
        self.assertEqual(encode("CTRL-SHIFT ESC"), b(0x29, 0x03))
        self.assertEqual(encode("ALT-SHIFT"), b(0xE1, 0x04))
        self.assertEqual(encode("ALT F4"), b(0x3D, 0x04))
        self.assertEqual(encode("SHIFT TAB"), b(0x2B, 0x02))
        self.assertEqual(encode("CTRL -"), b(0x2D, 0x01))

    # given: a line is just a single modifier name (CTRL, SHIFT, ALT, GUI)
    # when: it is encoded
    # then: that modifier's own keycode is pressed with no modifier bits,
    #       fixing encoder.jar's bug that types 'e' for a bare GUI
    def test_bare_modifiers(self):
        self.assertEqual(encode("CTRL"), b(0xE0, 0))
        self.assertEqual(encode("SHIFT"), b(0xE1, 0))
        self.assertEqual(encode("ALT"), b(0xE2, 0))
        self.assertEqual(encode("GUI"), b(0xE3, 0))  # encoder.jar: 08 00 ('e')

    # given: a script sets DEFAULT_DELAY (or the DEFAULTDELAY spelling)
    # when: it is encoded
    # then: that delay is added after every keystroke command, but not after
    #       DELAY or REM lines
    def test_default_delay(self):
        src = "DEFAULT_DELAY 100\nENTER\nDELAY 50\nSTRING a\nREM hi\nTAB"
        self.assertEqual(encode(src), b(0x28, 0, 0, 100, 0, 50,
                                        0x04, 0, 0, 100, 0x2B, 0, 0, 100))
        self.assertEqual(encode("DEFAULTDELAY 10\nENTER"), b(0x28, 0, 0, 10))

    # given: a REPEAT n follows a command, possibly with a REM in between
    # when: it is encoded
    # then: the last real command (with its default delay) is emitted n more
    #       times, and the REM is skipped over
    def test_repeat(self):
        self.assertEqual(encode("TAB\nREPEAT 3"), b(*[0x2B, 0] * 4))
        self.assertEqual(encode("DEFAULT_DELAY 5\nTAB\nREM x\nREPEAT 1"),
                         b(0x2B, 0, 0, 5, 0x2B, 0, 0, 5))

    # given: a script contains REM and // comments, blank and whitespace-only
    #     lines, and CRLF line endings
    # when: it is encoded
    # then: only the real command produces bytes
    def test_comments_and_blank_lines(self):
        self.assertEqual(encode("REM x\n\n// y\n   \nENTER\r\n"), b(0x28, 0))

    # given: a script has an unknown command, a character not in the US layout,
    #     a non-numeric delay, a REPEAT with nothing before it, extra
    #     arguments, or a combo with an invalid key
    # when: it is encoded
    # then: a CodecError is raised instead of producing bytes
    def test_errors(self):
        for bad in ["FOO", "STRING café", "DELAY abc", "REPEAT 2",
                    "GUI r x", "CTRL-x"]:
            with self.assertRaises(CodecError, msg=bad):
                encode(bad)

    # given: the third line of a script is invalid
    # when: it is encoded
    # then: the error message names line 3
    def test_error_has_line_number(self):
        with self.assertRaisesRegex(CodecError, "line 3"):
            encode("ENTER\nENTER\nBOGUS")


class Decode(unittest.TestCase):
    # given: an inject.bin has a key combo, split delay chunks, typed characters
    #     and a named key
    # when: it is decoded
    # then: back-to-back delays merge into one DELAY, consecutive characters
    #       merge into one STRING, and there are no warnings
    def test_basic(self):
        lines, warns = decode(b(0x15, 0x08, 0, 255, 0, 245,
                                0x0B, 0x02, 0x0C, 0, 0x28, 0))
        self.assertEqual(lines, ["GUI r", "DELAY 500", "STRING Hi", "ENTER"])
        self.assertEqual(warns, [])

    # given: an inject.bin has modifier combos, including a GUI key pressed with
    #     and without the GUI bit
    # when: it is decoded
    # then: combos are written with dash-joined modifiers in canonical order,
    #       and a modifier key pressed with its own bit is shown as just its name
    def test_combo_names(self):
        lines, _ = decode(b(0x4C, 0x05, 0x29, 0x03, 0xE3, 0, 0xE3, 0x08,
                            0x28, 0x02))
        self.assertEqual(lines, ["CTRL-ALT DELETE", "CTRL-SHIFT ESC", "GUI",
                                 "GUI", "SHIFT ENTER"])

    # given: an inject.bin has an unknown modifier bit and an odd trailing byte
    # when: it is decoded
    # then: the unknown pair becomes a REM line and both problems are reported
    #       as warnings
    def test_odd_and_unknown(self):
        lines, warns = decode(b(0x28, 0x10, 0x04))
        self.assertTrue(lines[0].startswith("REM"))
        self.assertEqual(len(warns), 2)

    # given: a STRING contains every character in the US layout
    # when: it is encoded and then decoded
    # then: the same STRING line comes back exactly
    def test_every_us_char_roundtrips(self):
        s = "".join(sorted(US_LAYOUT))
        lines, _ = decode(encode("STRING " + s))
        self.assertEqual(lines, ["STRING " + s])


SAMPLE = """\
REM Open a terminal and say hello
DEFAULT_DELAY 50
DELAY 1000
GUI r
DELAY 300
STRING cmd /k echo "Hello, World!" & ver
ENTER
CTRL-SHIFT ESC
DELAY 600
ALT F4
TAB
REPEAT 4
CTRL ALT DELETE
STRING  ~`{|}[]\\:;'<>?,./
SHIFT TAB
F5
"""


class RoundTrip(unittest.TestCase):
    # given: a realistic script uses delays, default delay, combos, REPEAT and
    #     punctuation-heavy strings
    # when: it is encoded, decoded, and the decoded script is encoded again
    # then: decoding gives no warnings and the second inject.bin is
    #       byte-identical to the first
    def test_encode_decode_encode(self):
        first = encode(SAMPLE)
        lines, warns = decode(first)
        self.assertEqual(warns, [])
        self.assertEqual(encode("\n".join(lines)), first)

    # given: a user has a script file and an output path in a folder that does
    #     not exist yet
    # when: they run duckcodec.py encode on it, then decode the result
    # then: the output folder is created, and the decoded script encodes to
    #       the same bytes as the original
    def test_cli(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "script.txt")
            out = os.path.join(td, "out", "inject.bin")
            with open(src, "w") as f:
                f.write(SAMPLE)
            tool = os.path.join(ROOT, "duckcodec.py")
            subprocess.run([sys.executable, tool, "encode", src, out],
                           check=True, capture_output=True)
            res = subprocess.run([sys.executable, tool, "decode", out],
                                 check=True, capture_output=True, text=True)
            self.assertEqual(encode(res.stdout), encode(SAMPLE))


if __name__ == "__main__":
    unittest.main()
