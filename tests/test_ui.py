import io
import os
import pty
import termios
import threading
import time
import unittest

from sshtac.ui import read_secret


def type_when_raw(master: int, slave: int, typed: bytes) -> None:
    """Type only once read_secret has turned line mode off. Keys typed before
    that are line-mode input, and macOS can keep them out of the raw read
    (a Ctrl+D or an unfinished line then never arrives), so read_secret waits forever."""
    deadline = time.monotonic() + 5
    while termios.tcgetattr(slave)[3] & termios.ICANON:
        if time.monotonic() > deadline:
            raise AssertionError("read_secret never left line mode")
        time.sleep(0.01)
    os.write(master, typed)


class TestReadSecret(unittest.TestCase):
    def start(self, typed: bytes, prompt: str = "PORT: "):
        """read_secret on a real terminal, with `typed` as the keystrokes.
        Returns (result, out, slave) once it has returned."""
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        before = termios.tcgetattr(slave)
        out = io.StringIO()
        result: dict = {"before": before}

        def run():
            try:
                result["value"] = read_secret(prompt, fd=slave, out=out)
            except BaseException as e:  # noqa: BLE001  (the test checks which)
                result["error"] = e

        t = threading.Thread(target=run, daemon=True)  # a hang must not block exit
        t.start()
        type_when_raw(master, slave, typed)
        t.join(5)
        self.assertFalse(t.is_alive(), "read_secret never returned")
        return result, out, slave

    def read(self, typed: bytes):
        result, out, _ = self.start(typed)
        return result, out.getvalue()

    def test_shows_a_star_per_character_never_the_text(self):
        result, shown = self.read("22é2\r".encode())
        self.assertEqual(result["value"], "22é2")
        self.assertEqual(shown, "PORT: ****\n")

    def test_backspace_and_ctrl_u_edit(self):
        result, _ = self.read(b"99\x7f\x7f12\x15abc\x7fd\r")
        self.assertEqual(result["value"], "abd")

    def test_arrow_keys_are_ignored(self):
        result, shown = self.read(b"2\x1b[A\x1b[D2\r")
        self.assertEqual(result["value"], "22")
        self.assertEqual(shown, "PORT: **\n")

    def test_ctrl_d_on_empty_line_is_eof(self):
        result, _ = self.read(b"\x04")
        self.assertIsInstance(result["error"], EOFError)

    def test_echo_is_restored(self):
        result, _, slave = self.start(b"x\r", prompt="")
        self.assertEqual(result.get("value"), "x")
        after, before = termios.tcgetattr(slave), result["before"]
        # PENDIN ("retype pending input") is a state bit the macOS kernel
        # sets itself when line mode comes back on; it isn't a setting.
        pendin = getattr(termios, "PENDIN", 0)
        after[3] &= ~pendin
        before[3] &= ~pendin
        self.assertEqual(after, before)


if __name__ == "__main__":
    unittest.main()
