import copy
import unittest

from sshtac import config
from sshtac.cli import take_name
from sshtac.core import command_finished
from sshtac.executor import assess, auto_blockers
from sshtac.policy import Classifier, Risk


class TestCommandFinished(unittest.TestCase):
    def test_same_prompt_back(self):
        self.assertTrue(command_finished("xs@web:~$", True, "xs@web:~$", 0.6))
        self.assertFalse(command_finished("xs@web:~$", True, "xs@web:~$", 0.2))  # still settling

    def test_changed_prompt_needs_longer_quiet(self):
        # After `cd /etc` the prompt is different; it still ends like one.
        self.assertFalse(command_finished("xs@web:/etc$", True, "xs@web:~$", 1.0))
        self.assertTrue(command_finished("xs@web:/etc$", True, "xs@web:~$", 1.6))
        self.assertTrue(command_finished("root@db:~#", True, None, 2.0))

    def test_not_finished(self):
        self.assertFalse(command_finished("xs@web:~$", False, "xs@web:~$", 9))  # cursor never left
        self.assertFalse(command_finished("Downloading 45%", True, "xs@web:~$", 9))
        self.assertFalse(command_finished("[sudo] password for xs:", True, None, 9))


class TestAutoBlockers(unittest.TestCase):
    def blockers(self, command, max_risk=Risk.MUTATING, **p):
        proposal = {"command": command, "risk": "read_only", "reversible": True,
                    "injection_suspected": False, **p}
        return auto_blockers(proposal, assess(command, proposal["risk"], Classifier([], [])), max_risk)

    def test_safe_commands_may_run(self):
        self.assertEqual(self.blockers("ls -la /etc"), [])
        self.assertEqual(self.blockers("systemctl restart nginx"), [])  # mutating, allowed by default

    def test_what_stops_it(self):
        self.assertIn("sshtac rates it destructive", self.blockers("rm -rf /var/www"))
        self.assertIn("sshtac rates it mutating", self.blockers("systemctl restart nginx", Risk.READ_ONLY))
        self.assertIn("it needs values from you", self.blockers("mysql -p{{PASS}}"))
        self.assertIn("the AI says it isn't reversible", self.blockers("ls", reversible=False))
        self.assertIn("the AI suspects an injection attempt", self.blockers("ls", injection_suspected=True))
        self.assertTrue(self.blockers("ls\nrm -rf /"))  # multi-line can't be approved at all
        # The model calling it destructive is enough, whatever sshtac thinks.
        self.assertIn("sshtac rates it destructive", self.blockers("ls", risk="destructive"))


class TestNameAndConfig(unittest.TestCase):
    def test_take_name(self):
        self.assertEqual(take_name(["--name", "HAL (x)", "-p", "22", "web"]), ("HAL (x)", ["-p", "22", "web"]))
        self.assertEqual(take_name(["--name=HAL", "--", "config"]), ("HAL", ["--", "config"]))
        self.assertEqual(take_name(["web", "--name", "x"]), (None, ["web", "--name", "x"]))  # ssh's
        with self.assertRaises(SystemExit):
            take_name(["--name"])

    def test_check_name(self):
        self.assertEqual(config.check_name("  HAL  "), "HAL")
        for bad in ("", "   ", "x" * 41, "HAL\x1b[2J"):
            with self.assertRaises(config.ConfigError, msg=repr(bad)):
                config.check_name(bad)

    def test_auto_settings_checked(self):
        for section, key, value in (("auto", "steps", 0), ("auto", "steps", 11), ("auto", "max_risk", "destructive"),
                                    ("auto", "delay", 61.0), ("auto", "timeout", 1.0), ("ai", "name", "a\nb")):
            data = copy.deepcopy(config.DEFAULTS)
            data[section][key] = value
            with self.assertRaises(config.ConfigError, msg=f"{section}.{key}={value!r}"):
                config.from_dict(data)


class TestReport(unittest.TestCase):
    def test_auto_events_in_the_report(self):
        from sshtac.auditreport import _event

        self.assertIn("Approved automatically", _event({"event": "approved", "auto": True}, {}, False, None)[0])
        self.assertIn("rates it destructive", _event(
            {"event": "auto_stop", "commands": 2, "reason": "sshtac rates it destructive"}, {}, False, None)[0])
        self.assertIn("sshtac 0.9", _event({"event": "session_start", "version": "0.9"}, {}, False, None)[0])


if __name__ == "__main__":
    unittest.main()
