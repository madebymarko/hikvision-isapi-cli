"""Tests for hikcli.py against mock_device.py.  Run:  python -m unittest -v"""
import contextlib
import io
import os
import subprocess
import sys
import unittest
from unittest import mock

import hikcli
import mock_device

PORT = 8098


def client(password=mock_device.PASSWORD):
    return hikcli.Client("127.0.0.1", "admin", password, port=PORT)


def run(fn, inputs=()):
    out = io.StringIO()
    with mock.patch("builtins.input", side_effect=list(inputs)), contextlib.redirect_stdout(out):
        fn()
    return out.getvalue()


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = mock_device.start_in_thread(PORT)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        mock_device.FAILS["n"] = 0
        mock_device.LOG.clear()

    def test_login_confirms_and_shows_device(self):
        out = run(hikcli.App(client()).login)
        self.assertIn("Login OK", out)
        self.assertIn("DS-K1T808MFWX-B", out)
        self.assertIn("V3.4.5", out)
        self.assertEqual(mock_device.LOG[0], ("GET", "/ISAPI/Security/userCheck"))

    def test_wrong_password_is_one_attempt_and_reports_attempts_left(self):
        with self.assertRaises(hikcli.ISAPIError) as e:
            run(hikcli.App(client("nope")).login)
        self.assertIn("wrong username or password", str(e.exception))
        self.assertIn("4 attempt(s) left", str(e.exception))
        self.assertEqual(mock_device.FAILS["n"], 1)  # no automatic retries that would burn lockout attempts

    def test_guard_blocks_every_write_except_door_open(self):
        c = client()
        for method, path in [("PUT", "/ISAPI/System/reboot"), ("PUT", "/ISAPI/AccessControl/UserInfo/Modify?format=json"),
                             ("POST", "/ISAPI/AccessControl/UserInfo/Record?format=json"), ("DELETE", "/ISAPI/AccessControl/UserInfo/Delete"),
                             ("PUT", "/ISAPI/System/factoryReset"), ("PUT", "/ISAPI/AccessControl/RemoteControl/door/1/extra")]:
            with self.assertRaises(hikcli.ISAPIError, msg=f"{method} {path}"):
                c.request(method, path, "{}", "application/json")
        self.assertEqual(mock_device.LOG, [])  # nothing reached the device

    def test_simple_reads(self):
        app = hikcli.App(client())
        self.assertIn("cpuUtilization", run(lambda: app.simple_get("/ISAPI/System/status")))
        self.assertIn("192.168.10.21", run(lambda: app.simple_get("/ISAPI/System/Network/interfaces")))
        self.assertIn("doorLockStatus", run(lambda: app.simple_get("/ISAPI/AccessControl/AcsWorkStatus?format=json")))
        self.assertIn("not be supported", run(lambda: app.simple_get("/ISAPI/Nope")))

    def test_counts(self):
        app = hikcli.App(client())
        self.assertEqual(run(lambda: app.count("/ISAPI/AccessControl/UserInfo/Count?format=json", "UserInfoCount")).strip(), str(len(mock_device.PERSONS)))
        self.assertEqual(run(lambda: app.count("/ISAPI/AccessControl/CardInfo/Count?format=json", "CardInfoCount")).strip(), str(len(mock_device.CARDS)))

    def test_persons_paged_over_multiple_pages(self):
        out = run(hikcli.App(client()).persons)
        self.assertIn(f"{len(mock_device.PERSONS)} person(s)", out)
        self.assertIn("00000005", out)  # leading zeros kept
        searches = [p for m, p in mock_device.LOG if m == "POST"]
        self.assertEqual(len(searches), 2)

    def test_events_decoded_with_verified_minor_codes(self):
        out = run(hikcli.App(client()).events, ["2026-10-28", "", "", "200"])
        self.assertIn("Face OK", out)
        self.assertIn("Card OK", out)
        self.assertIn("Face failed", out)
        self.assertIn("Door unlocked", out)
        self.assertIn("26 event(s)", out)
        filtered = run(hikcli.App(client()).events, ["2026-10-28", "", "00000004", "200"])
        self.assertIn("2 event(s)", filtered)

    def test_event_count(self):
        self.assertIn("26 access event(s)", run(hikcli.App(client()).event_count, ["2026-10-28", ""]))

    def test_door_open_needs_confirmation(self):
        out = run(hikcli.App(client()).open_door, ["1", "no"])
        self.assertIn("cancelled", out)
        self.assertNotIn("PUT", [m for m, _ in mock_device.LOG])
        out = run(hikcli.App(client()).open_door, ["1", "OPEN"])
        self.assertIn("Door 1 open command accepted", out)
        self.assertEqual([x for x in mock_device.LOG if x[0] == "PUT"], [("PUT", "/ISAPI/AccessControl/RemoteControl/door/1?format=json")])

    def test_watch_live_events(self):
        out = run(hikcli.App(client()).watch)
        self.assertIn("Face OK", out)
        self.assertIn("Mark", out)
        self.assertIn("Card OK", out)
        self.assertNotIn("heartBeat", out)

    def test_custom_get_only_isapi_paths(self):
        app = hikcli.App(client())
        self.assertIn("must start with /ISAPI/", run(app.custom_get, ["/etc/passwd"]))
        self.assertIn("deviceName", run(app.custom_get, ["/ISAPI/System/deviceInfo"]))

    def test_full_cli_session(self):
        script = "\n".join(["admin", "1", "", "9", "", "q"]) + "\n"
        env = {**os.environ, "HIK_PASSWORD": mock_device.PASSWORD, "PYTHONIOENCODING": "utf-8"}
        p = subprocess.run([sys.executable, "hikcli.py", "127.0.0.1", "--port", str(PORT)], input=script, capture_output=True, text=True, env=env, timeout=30,
                           cwd=os.path.dirname(os.path.abspath(__file__)))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Login OK", p.stdout)
        self.assertIn("Open a door remotely", p.stdout)
        self.assertIn("Main Entrance", p.stdout)
        self.assertIn(f"{len(mock_device.PERSONS)} person(s)", p.stdout)


if __name__ == "__main__":
    unittest.main()
