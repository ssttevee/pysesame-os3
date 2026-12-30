import json
import unittest
from pathlib import Path

V = json.loads(Path(__file__).with_name("trace.json").read_text())


class ClientTests(unittest.TestCase):
    def setUp(self):
        from sesame_protocol import Client

        self.client = Client(bytes(range(16)))

    def feed(self, name):
        return self.client.feed(bytes.fromhex(V[name]))

    def active(self):
        for name in ("initial", "accepted", "settings", "open"):
            self.feed(name)

    def test_faults_are_independent_of_position_and_battery(self):
        from sesame_protocol import Status

        for flags, position, clutch, critical, low in (
            (0x03, True, True, False, False),
            (0x0A, True, False, True, False),
            (0x22, True, False, False, True),
            (0x14, False, False, False, False),
            (0x2F, None, True, True, True),
            (0x00, None, False, False, False),
        ):
            with self.subTest(flags=hex(flags)):
                status = Status(3000, 0, None, flags)
                self.assertIs(status.locked, position)
                self.assertIs(status.in_lock_range, bool(flags & 2))
                self.assertIs(status.in_unlock_range, bool(flags & 4))
                self.assertIs(status.clutch_failed, clutch)
                self.assertIs(status.motor_critical, critical)
                self.assertIs(status.low_battery, low)
                self.assertEqual(status.battery_percent, 100)

    def test_push(self):
        from sesame_protocol import Settings, Status

        self.feed("initial")
        self.feed("accepted")
        self.assertEqual(self.feed("settings").event, Settings(-90, 30, 120))
        self.assertFalse(self.client.ready)
        status = self.feed("open").event
        self.assertIsInstance(status, Status)
        self.assertEqual(
            (status.battery_mv, status.battery_percent, status.position, status.target),
            (2800, 50, 30, None),
        )
        self.assertFalse(status.in_lock_range)
        self.assertTrue(status.in_unlock_range)
        self.assertTrue(status.stopped)
        self.assertIs(status.locked, False)
        self.assertTrue(self.client.ready)
        self.assertEqual(Status(2850, 0, None, 0).battery_percent, 70)
        self.assertEqual(Status(2825, 0, None, 0).battery_percent, 60)
        self.assertEqual(Status(2000, 0, None, 0).battery_percent, 0)
        self.assertEqual(Status(3000, 0, None, 0).battery_percent, 100)

    def test_commands(self):
        from sesame_protocol import Command, NotReady, Reply

        self.active()
        before = self.client.status
        with self.assertRaises(ValueError):
            self.client.lock("a" * 21)
        self.assertEqual(
            [x.hex() for x in self.client.lock("abcdefghijklmnopqrst")], V["lock"]
        )
        with self.assertRaises(NotReady):
            self.client.unlock()
        self.assertEqual(self.feed("lock_ack").event, Reply(Command.LOCK, 0))
        self.assertIs(self.client.status, before)
        moving = self.feed("moving").event
        self.assertEqual(
            (moving.position, moving.target, moving.locked, moving.stopped),
            (-15, -90, None, False),
        )
        self.assertIs(self.feed("closed").event.locked, True)
        self.assertEqual([x.hex() for x in self.client.unlock()], V["unlock"])
        self.assertEqual(self.feed("unlock_ack").event, Reply(Command.UNLOCK, 0))
        both = self.feed("both").event
        self.assertTrue(both.in_lock_range and both.in_unlock_range)
        self.assertIsNone(both.locked)
        self.assertIs(self.feed("manual").event.locked, False)

    def test_guard(self):
        from sesame_protocol import NotReady

        for name in ("initial", "accepted", "settings", "open"):
            with self.assertRaises(NotReady):
                self.client.lock()
            self.feed(name)

    def test_login(self):
        from sesame_protocol import Authenticated

        self.assertFalse(self.client.authenticated)
        result = self.feed("initial")
        self.assertEqual(result.writes, (bytes.fromhex(V["login"][0]),))
        self.assertNotIn(repr(result.writes[0]), repr(result))
        self.assertFalse(self.client.authenticated)
        self.assertEqual(self.feed("accepted").event, Authenticated(123456))
        self.assertTrue(self.client.authenticated)
        self.assertFalse(self.client.ready)
