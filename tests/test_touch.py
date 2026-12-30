import unittest
from struct import pack
from uuid import UUID

from test_safety import INITIAL, KEY, LOGIN, STATUS, incoming

import sesame_protocol as sp

TOUCH = pack("<BBHhhhB", 8, 81, 2801, 3, 4, 5, 0)


class Touch(unittest.TestCase):
    def test_explicit_writes(self):
        name = UUID(bytes=bytes(range(16)))
        for model, enabled in ((9, False), (10, True), (25, True), (26, 1)):
            client = self.start(model, allow_writes=enabled)
            client.feed(incoming(1, TOUCH))
            with self.assertRaises(sp.NotReady):
                client.delete_passcode("01020304", confirm=True)
        client = self.start(9, allow_writes=True)
        with self.assertRaises(sp.NotReady):
            client.add_passcode("0123", name, confirm=True)
        client.feed(incoming(1, TOUCH))
        for confirm in (False, 1, "yes"):
            with self.assertRaises(sp.NotReady):
                client.add_passcode("0123", name, confirm=confirm)
        for invalid in ("123", "987654x", "１２３４", "1" * 17, 1234):
            with self.assertRaises(ValueError) as error:
                client.delete_passcode(invalid, confirm=True)
            self.assertNotIn(str(invalid), str(error.exception))
        frames = client.add_passcode("0123", name, confirm=True)
        plain = bytes([138, 240, 0, 4, 0, 1, 2, 3]) + bytes(12) + b"\x10" + name.bytes
        wire = incoming(0, plain)[1:]
        self.assertEqual(
            frames, (b"\x01" + wire[:19], b"\0" + wire[19:38], b"\x04" + wire[38:])
        )
        with self.assertRaises(sp.NotReady):
            client.delete_passcode("0123", confirm=True)
        self.assertEqual(
            client.feed(incoming(2, bytes([7, 138, 0]))).event,
            sp.Reply(sp.Command.ADD_PASSCODE, 0),
        )
        self.assertEqual(client.status.passcodes, 5)
        with self.assertRaises(sp.ProtocolError):
            client.feed(incoming(3, bytes([7, 138, 0])))
        client = self.start(26, allow_writes=True)
        client.feed(incoming(1, TOUCH))
        self.assertEqual(
            client.delete_passcode("01020304", confirm=True),
            (incoming(0, bytes([124, 0, 1, 0, 2, 0, 3, 0, 4])),),
        )
        self.assertEqual(client.feed(incoming(2, bytes([7, 124, 4]))).event.result, 4)
        client.disconnect()
        with self.assertRaises(sp.ProtocolError):
            client.feed(INITIAL)

    def start(self, model=9, **kwargs):
        client = sp.TouchClient(KEY, model=model, **kwargs)
        client.feed(INITIAL)
        client.feed(incoming(0, LOGIN))
        return client

    def test_monitor(self):
        for model in (9, 10, 25, 26):
            client = self.start(model)
            self.assertFalse(client.ready)
            result = client.feed(incoming(1, TOUCH))
            self.assertEqual(result.event, sp.TouchStatus(2801, 3, 4, 5))
            self.assertTrue(client.ready)
            self.assertFalse(hasattr(client, "unlock"))
            self.assertEqual(client.feed(incoming(2, b"\x08\x7e987654")), sp.Result())
            with self.assertRaises(sp.ProtocolError):
                client.feed(incoming(3, STATUS))
            self.assertFalse(client.ready)
            self.assertIsNone(client.status)
        with self.assertRaises(ValueError):
            self.start(5)
        with self.assertRaises(sp.ProtocolError):
            self.start().feed(incoming(1, TOUCH[:4] + b"\xff\xff" + TOUCH[6:]))
