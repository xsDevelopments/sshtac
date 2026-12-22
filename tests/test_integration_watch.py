"""Watch mode end to end in a real tmux server on a private socket.

A fake `ssh` on PATH plays the server (sysx-agent): `diagnostic` prints a
heartbeat, one delta report and more heartbeats; actions and queries are
recorded to a file. The model is the scripted fake (SSHTAC_TEST_FAKE_MODEL=1).
Exercises: the F9 key path, the launcher, the three panes, an auto-executed
block, an approval in the watch window, pause (server flag + chat briefing),
stop (run summary saved), and the status line.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from sshtac import config
from sshtac.launcher import launch, tac_env

SOCKET = f"sshtac-wtest-{os.getpid()}"
SESSION = "sshtac-local"

FAKE_SSH = r'''#!{python}
import json, os, sys, time
argv = sys.argv[1:]
words = argv[argv.index("--") + 2:]
if words[:1] == ["--run-id"]:
    words = words[2:]
with open(os.environ["FAKE_SSH_LOG"], "a") as f:
    f.write(" ".join(words) + "\n")
def result(**kw):
    print("SYSX RESULT " + json.dumps({{"result": "ok", **kw}}), flush=True)
if words == ["status"]:
    result(version="fake", paused=False, isolated=False)
elif words == ["query", "neverblock"]:
    print("10.8.0.0/24\n203.0.113.10/32")
elif words[:1] in (["pause"], ["resume"]) or words[:1] == ["action"]:
    result(verb=words[-1] if words[0] != "action" else words[1])
elif words[:1] == ["query"]:
    print("fake query output")
elif words[:1] == ["diagnostic"]:
    print("SYSX HEARTBEAT 2026-12-11T10:00:00+00:00 ok", flush=True)
    time.sleep(1)
    print("=== SYSX DELTA BEGIN 2026-12-11T10:00:01+00:00 0a1b2c3d ===")
    for line in ("SUMMARY triggered=ssh_auth host=fake interval=10", "[ssh_auth]",
                 "failed logins: 500 from 198.51.100.9", "FAKE_VERDICT active_attack",
                 "FAKE_ACTION block_ip 198.51.100.9 600", "FAKE_ACTION kill_pid 4242"):
        print("  " + line)
    print("=== SYSX DELTA END 0a1b2c3d ===", flush=True)
    while True:
        time.sleep(1)
        print("SYSX HEARTBEAT 2026-12-11T10:00:02+00:00 ok", flush=True)
else:
    print("SYSX RESULT " + json.dumps({{"result": "rejected"}}))
    sys.exit(2)
'''


def tmux(*args: str, check: bool = True) -> str:
    return subprocess.run(["tmux", "-L", SOCKET, *args], capture_output=True, text=True, check=check).stdout


def sshtac(*args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, **tac_env()}
    return subprocess.run([sys.executable, "-m", "sshtac", "--socket", SOCKET, *args],
                          capture_output=True, text=True, env=env, timeout=30)


def wait_for(pred, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.15)
    return False


def pane_text(pane: str) -> str:
    return tmux("capture-pane", "-p", "-J", "-t", pane, "-S", "-200", check=False)


@unittest.skipUnless(shutil.which("tmux") and shutil.which("bash"), "needs tmux and bash")
class TestWatchEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(lambda: subprocess.run(["tmux", "-L", SOCKET, "kill-server"], capture_output=True))
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        root = Path(cls.tmp.name)
        cls.saved_env = dict(os.environ)
        cls.addClassCleanup(lambda: (os.environ.clear(), os.environ.update(cls.saved_env)))
        bin_dir = root / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "ssh"
        fake.write_text(FAKE_SSH.format(python=sys.executable))
        fake.chmod(0o755)
        cls.calls_file = root / "ssh-calls.log"
        cls.calls_file.write_text("")
        key = root / "agent-key"
        key.write_text("not a real key\n")
        conf_dir = root / "conf"
        (conf_dir / "profiles").mkdir(parents=True)
        (conf_dir / "config.toml").write_text("[tmux]\nclipboard = \"off\"\n")
        profile = (Path(__file__).resolve().parent.parent / "sshtac" / "watch" / "profiles" / "tiered-a.toml")
        text = Path(config.__file__).with_name("watch").joinpath("profiles", "tiered-a.toml").read_text() \
            if not profile.exists() else profile.read_text()
        text = text.replace('name = "tiered-a"', f'name = "fake"\nhost = "fakehost"\nssh_key = "{key}"')
        text = text.replace("poll_interval = 30", "poll_interval = 10")
        (conf_dir / "profiles" / "fake.toml").write_text(text)
        os.environ.update({
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "FAKE_SSH_LOG": str(cls.calls_file),
            "SSHTAC_TMUX_SOCKET": SOCKET,
            "SSHTAC_TEST_FAKE_MODEL": "1",
            "XDG_STATE_HOME": str(root / "state"),
            "SSHTAC_CONFIG": str(conf_dir / "config.toml"),
        })
        cls.state = root / "state"
        cls.cfg = config.load()
        launch([], cls.cfg, attach=False, shell_argv=["env", "-i", "PATH=/usr/bin:/bin", "PS1=t$ ",
                                                       "bash", "--norc", "--noprofile"])
        opt = lambda n: tmux("show-options", "-v", "-t", f"={SESSION}:", n).strip()
        cls.chat = opt("@sshtac_chat_pane")
        assert wait_for(lambda: "execute pane connected" in pane_text(cls.chat)), "session didn't start"

    def opt(self, name):
        return tmux("show-options", "-v", "-q", "-t", f"={SESSION}:", name).strip()

    def audit_text(self):
        files = sorted((self.state / "sshtac").glob("audit-sshtac-local-watch-*.jsonl"))
        return files[-1].read_text() if files else "(no watch audit log)"

    def calls(self):
        return self.calls_file.read_text().splitlines()

    def test_full_run(self):
        # The bindings: F9 family in the root table, send-selection now in copy mode.
        root = tmux("list-keys", "-T", "root")
        self.assertIn("_watch-key open", root)
        self.assertIn("_watch-key pause", root)
        self.assertIn("_watch-key stop", root)
        self.assertIn("S-F7", tmux("list-keys", "-T", "copy-mode"))

        # F9: what its binding runs.
        r = sshtac("_watch-key", "open", "--session", SESSION)
        self.assertEqual(r.returncode, 0, r.stderr)
        win = self.opt("@sshtac_watch_window")
        self.assertTrue(win.startswith("@"))
        ctl = tmux("list-panes", "-t", win, "-F", "#{pane_id}").split()[0]
        self.assertTrue(wait_for(lambda: "Profile [" in pane_text(ctl)), pane_text(ctl))
        tmux("send-keys", "-t", ctl, "fake", "Enter")
        self.assertTrue(wait_for(lambda: "watch>" in pane_text(ctl)), pane_text(ctl))
        self.assertIn("WATCH MODE — profile fake", pane_text(ctl))
        tmux("send-keys", "-t", ctl, "Enter")  # start → connection test → confirmation
        self.assertTrue(wait_for(lambda: "in AUTO mode? [y/N]" in pane_text(ctl)), pane_text(ctl))
        self.assertIn("connected: sysx-agent fake", pane_text(ctl))
        tmux("send-keys", "-t", ctl, "y", "Enter")

        # Three panes; the block runs on its own, kill_pid waits for approval.
        self.assertTrue(wait_for(lambda: len(tmux("list-panes", "-t", win, "-F", "#{pane_id}").split()) == 3), pane_text(ctl))
        self.assertTrue(wait_for(lambda: "action block_ip 198.51.100.9 600" in self.calls(), 15), self.calls())
        self.assertTrue(wait_for(lambda: "1 WAITING" in self.opt("@sshtac_watch_status")), self.audit_text())
        self.assertTrue(wait_for(lambda: self.opt("@sshtac_watch_alert") == "1"))
        self.assertNotIn("action kill_pid 4242", self.calls())
        self.assertIn("diagnostic --interval 10", " ".join(self.calls()))

        # F8 in the watch window approves the held action (not the chat's proposal).
        r = sshtac("approve", "--session", SESSION, "--window", win)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(wait_for(lambda: "action kill_pid 4242" in self.calls()), self.calls())

        # Shift+F9: pause sets the server flag and hands a briefing to the chat.
        sshtac("_watch-key", "pause", "--session", SESSION)
        self.assertTrue(wait_for(lambda: "pause" in self.calls()))
        self.assertTrue(wait_for(lambda: "PAUSED" in self.opt("@sshtac_watch_status")))
        self.assertTrue(wait_for(lambda: "[watch] Watch mode was paused" in pane_text(self.chat)), pane_text(self.chat))
        # Typing in the control pane while paused is fine; /resume resumes.
        tmux("send-keys", "-t", ctl, "/resume", "Enter")
        self.assertTrue(wait_for(lambda: "resume" in self.calls()))
        # /ask answers in the control pane without pausing or running anything.
        ran = list(self.calls())
        tmux("send-keys", "-t", ctl, "/ask how is it going?", "Enter")
        self.assertTrue(wait_for(lambda: "scripted briefing for: how is it going?" in pane_text(ctl)), pane_text(ctl))
        self.assertNotIn("PAUSED", self.opt("@sshtac_watch_status"))
        self.assertEqual([c for c in self.calls() if c.startswith("action")], [c for c in ran if c.startswith("action")])

        # Ctrl+F9: stop, summary, saved run.
        sshtac("_watch-key", "stop", "--session", SESSION)
        self.assertTrue(wait_for(lambda: "stopped: stopped with Ctrl+F9" in pane_text(ctl)), pane_text(ctl))
        saved = (self.state / "sshtac" / "runs" / "runs.jsonl").read_text().splitlines()
        summary = json.loads(saved[-1])
        self.assertEqual(summary["profile"], "fake")
        self.assertEqual(summary["actions"]["executed"], 2)
        self.assertEqual(summary["actions"]["approved"], 1)
        self.assertIn("stopped", self.opt("@sshtac_watch_status"))
        # Enter closes the window (log pane included) and clears the marker, so
        # F9 opens a fresh launcher.
        self.assertIn("Press Enter to close the watch window", pane_text(ctl))
        tmux("send-keys", "-t", ctl, "Enter")
        self.assertTrue(wait_for(lambda: win not in tmux("list-windows", "-t", f"={SESSION}", "-F", "#{window_id}")))
        self.assertEqual(self.opt("@sshtac_watch_window"), "")
        audit = sorted((self.state / "sshtac").glob("audit-sshtac-local-watch-*.jsonl"))
        self.assertTrue(audit)
        kinds = [json.loads(l)["event"] for l in audit[-1].read_text().splitlines()]
        for kind in ("run_start", "delta_report", "verdict", "action_executed", "action_held", "paused", "ask", "answer", "run_end"):
            self.assertIn(kind, kinds)

    def test_start_without_the_form(self):
        r = sshtac("watch", "start", "--all")  # no profile: never guessed
        self.assertEqual(r.returncode, 2)
        self.assertEqual(sshtac("watch", "start", "--profile", "nope", "--all").returncode, 1)
        self.assertEqual(sshtac("watch", "start", "--profile", "fake", "--session", "nope").returncode, 1)
        self.assertEqual(self.opt("@sshtac_watch_window"), "")

        r = sshtac("watch", "start", "--profile", "fake", "--all")
        self.assertEqual(r.returncode, 0, r.stderr)
        win = self.opt("@sshtac_watch_window")
        self.assertTrue(wait_for(lambda: len(tmux("list-panes", "-t", win, "-F", "#{pane_id}").split()) == 3))
        # A second start leaves the running one alone.
        r = sshtac("watch", "start", "--profile", "fake", "--session", SESSION)
        self.assertIn("already open", r.stdout)
        self.assertEqual(self.opt("@sshtac_watch_window"), win)
        sshtac("_watch-key", "stop", "--session", SESSION)
        self.assertTrue(wait_for(lambda: "stopped" in self.opt("@sshtac_watch_status")))
        tmux("kill-window", "-t", win)
        tmux("set-option", "-u", "-t", f"={SESSION}:", "@sshtac_watch_window")


class TestStartNow(unittest.TestCase):
    """The unattended start: retries the connection, then falls back to the form."""

    def launcher(self, name="sentry-test"):
        from unittest import mock

        from sshtac.watch import app

        self.said = []
        ui = mock.Mock()
        ui.say = lambda text, *a, **k: self.said.append(text)
        return app.Launcher(ui, "web.example.com", name)

    def test_retries_then_starts(self):
        la = self.launcher("bedding-in")
        answers = iter([False, True])
        p = la.start_now(lambda p: next(answers), wait=0)
        self.assertEqual(p["name"], "bedding-in")
        la.ui.read_line.assert_not_called()

    def test_gives_up_to_the_form(self):
        la = self.launcher("bedding-in")
        self.assertIsNone(la.start_now(lambda p: False, wait=0))
        self.assertIn("did not start by itself", self.said[-1])

    def test_bad_profile_goes_to_the_form(self):
        self.assertIsNone(self.launcher("no-such-profile").start_now(lambda p: True, wait=0))


if __name__ == "__main__":
    unittest.main()
