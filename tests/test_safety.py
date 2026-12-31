import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.cmac import CMAC

from pysesame_os3 import (
    Client,
    Command,
    NotReady,
    ProtocolError,
    Reply,
    Result,
    Status,
)

KEY = bytes(range(16))
TOKEN = b"ABCD"
INITIAL = b"\x03\x08\x0e" + TOKEN
LOGIN = bytes([7, 2, 0, 1, 2, 3, 4])
STATUS = bytes([8, 81, 0, 11, 0, 128, 1, 0, 18])


def incoming(count, message, token=TOKEN):
    mac = CMAC(AES(KEY))
    mac.update(token)
    nonce = count.to_bytes(9, "little") + token
    return b"\x05" + AESCCM(mac.finalize(), tag_length=4).encrypt(
        nonce, message, b"\x00"
    )


class Safety(unittest.TestCase):
    def start(self):
        self.c = Client(KEY)
        self.c.feed(INITIAL)

    def active(self):
        self.start()
        self.c.feed(incoming(0, LOGIN))
        self.c.feed(incoming(1, STATUS))

    def assert_closed(self):
        self.assertIsNone(self.c.status)
        self.assertIsNone(self.c.settings)
        self.assertFalse(self.c.authenticated)
        self.assertFalse(self.c.ready)
        with self.assertRaises(NotReady):
            self.c.unlock()

    def fatal(self, packet):
        with self.assertRaises(ProtocolError):
            self.c.feed(packet)
        self.assert_closed()
        with self.assertRaises(ProtocolError):
            self.c.feed(INITIAL[:-1] + b"X")

    def test_contact(self):
        self.active()
        for i, opened in enumerate((True, False)):
            item = 90 if opened else 91
            self.assertEqual(self.c.report_contact(opened), (incoming(i, bytes([item])),))
            self.assertTrue(self.c.ready)
        self.c.unlock()
        with self.assertRaises(NotReady):
            self.c.report_contact(True)
        for i, item in enumerate((90, 91)):
            event = self.c.feed(incoming(i + 2, bytes([7, item, i]))).event
            self.assertNotIsInstance(event, Reply)
            self.assertEqual(event.result, i)
            self.assertFalse(self.c.ready)
        reply = self.c.feed(incoming(4, bytes([7, 83, 0]))).event
        self.assertEqual(reply, Reply(Command.UNLOCK, 0))
        self.c.disconnect()
        with self.assertRaises(NotReady):
            self.c.report_contact(False)

    def test_ops(self):
        self.active()
        for bad in (True, 5.0, 0, 65535, 10):
            with self.assertRaises(ValueError):
                self.c.set_ops_delay(bad)
        for bad in (0, 1, None, "off"):
            with self.assertRaises(ValueError):
                self.c.report_contact(bad)
        before = self.c.feed(incoming(2, bytes([8, 92, 255, 255]))).event
        self.assertEqual(before.raw, 65535)
        self.assertEqual(self.c.set_ops_delay(5), (incoming(0, bytes([92, 5, 0])),))
        self.assertEqual(self.c.feed(incoming(3, bytes([7, 92, 0]))).event.result, 0)
        self.assertIs(self.c.ops_delay, before)
        self.c.feed(incoming(4, bytes([8, 92, 5, 0])))
        self.assertEqual(self.c.ops_delay.raw, 5)
        self.assertIsNone(self.c.settings)
        self.c.disconnect()
        self.assertIsNone(self.c.ops_delay)

    def test_device_configuration(self):
        self.active()
        for bad in (-1, 1, 2, 4, 3601, 65536, False, 3.0):
            with self.assertRaises(ValueError):
                self.c.set_auto_lock(bad)
        for bad in (-1, 2**32, True, 3.5):
            with self.assertRaises(ValueError):
                self.c.set_time(bad)
        for i, (method, value, body) in enumerate(
            (
                (self.c.set_auto_lock, 0, b"\x0b\x00\x00"),
                (self.c.set_auto_lock, 3600, b"\x0b\x10\x0e"),
                (self.c.set_time, 0x89ABCDEF, b"\x08\xef\xcd\xab\x89"),
            )
        ):
            self.assertEqual(method(value), (incoming(i, body),))
            with self.assertRaises(NotReady):
                self.c.lock()
            code = i % 2
            reply = self.c.feed(incoming(i + 2, bytes((7, body[0], code))))
            self.assertEqual(reply.event, Reply(Command(body[0]), code))
            self.assertIsNone(self.c.settings)
        self.c.set_time(1)
        self.fatal(incoming(5, bytes((7, 11, 0))))

    def test_bad_credentials(self):
        for bad in (b"", bytes(15), bytes(17), "0" * 16):
            with self.assertRaises(ValueError):
                Client(bad)
        self.c = Client(bytes(16))
        self.c.feed(INITIAL)
        self.fatal(incoming(0, LOGIN))

    def test_only_login_tag_failure_is_auth_error(self):
        from pysesame_os3 import LoginAuthenticationError

        self.start()
        with self.assertRaises(LoginAuthenticationError):
            self.c.feed(incoming(0, LOGIN, b"WXYZ"))
        self.assert_closed()
        for packet in (
            incoming(0, STATUS), incoming(0, LOGIN[:-1]), b"\x05x",
            incoming(0, LOGIN, b"WXYZ")[:-1],
        ):
            self.start()
            with self.assertRaises(ProtocolError) as caught:
                self.c.feed(packet)
            self.assertNotIsInstance(caught.exception, LoginAuthenticationError)
        self.active()
        with self.assertRaises(ProtocolError) as caught:
            self.c.feed(incoming(2, STATUS, b"WXYZ"))
        self.assertNotIsInstance(caught.exception, LoginAuthenticationError)
        self.assert_closed()

    def test_authenticated_short_login_rejection(self):
        self.start()
        with self.assertRaisesRegex(ProtocolError, "login failed") as caught:
            self.c.feed(incoming(0, bytes([7, 2, 5])))
        self.assertIs(type(caught.exception), ProtocolError)
        self.assert_closed()

    def test_short_login_rejection_with_wrong_key(self):
        from pysesame_os3 import LoginAuthenticationError

        self.c = Client(bytes(16))
        self.c.feed(INITIAL)
        with self.assertRaises(LoginAuthenticationError):
            self.c.feed(incoming(0, bytes([7, 2, 5])))
        self.assert_closed()

    def test_no_secret_repr(self):
        self.start()
        self.assertNotIn(repr(KEY), repr(self.c))
        self.assertNotIn(KEY.hex(), repr(self.c))

    def test_handshake(self):
        for packet in (
            INITIAL[:-1],
            INITIAL + b"x",
            incoming(0, LOGIN),
            b"\x03" + LOGIN,
        ):
            self.c = Client(KEY)
            self.fatal(packet)
        for packet in (
            INITIAL,
            b"\x03" + LOGIN,
            incoming(0, STATUS),
            incoming(0, LOGIN[:-1]),
            incoming(0, bytes([7, 2, 4, 0, 0, 0, 0])),
        ):
            self.start()
            self.fatal(packet)

    def test_active_bad_frame(self):
        for packet in (
            b"",
            b"\x05",
            b"\x05x",
            b"\x03" + STATUS,
            b"\x07x",
            b"\x85x",
            b"\x04x",
            b"\x00x",
            b"\x01" + bytes(20),
            incoming(1, STATUS),
            incoming(2, STATUS)[:-1] + b"x",
            INITIAL,
        ):
            self.active()
            self.fatal(packet)

    def test_authenticated_malformed(self):
        for message in (
            b"",
            bytes([8]),
            bytes([9, 250, 1]),
            bytes([8, 92, 1]),
            LOGIN,
            STATUS[:-1],
            STATUS + b"x",
            bytes([8, 80]),
            bytes([7, 82, 0]),
            bytes([8, 14]) + TOKEN,
        ):
            self.active()
            self.fatal(incoming(2, message))

    def test_reassembly(self):
        self.start()
        packet = incoming(0, LOGIN)
        self.assertIsNone(self.c.feed(b"\x01" + packet[1:3]).event)
        self.assertIsNone(self.c.feed(b"\x00" + packet[3:6]).event)
        self.assertFalse(self.c.authenticated)
        self.c.feed(b"\x04" + packet[6:])
        self.assertTrue(self.c.authenticated)

    def test_bound_and_restart(self):
        self.active()
        self.c.feed(b"\x01x")
        self.fatal(b"\x01y")
        self.active()
        self.c.feed(b"\x01" + bytes(19))
        for _ in range(12):
            self.c.feed(b"\x00" + bytes(19))
        self.fatal(b"\x00" + bytes(10))

    def test_disconnect(self):
        self.active()
        self.c.feed(incoming(2, bytes([8, 80]) + bytes(6)))
        self.assertIsNotNone(self.c.settings)
        self.c.lock()
        self.c.feed(b"\x01x")
        self.c.disconnect()
        self.assert_closed()
        self.fatal(INITIAL)
        self.c.disconnect()
        new = b"WXYZ"
        self.assertEqual(len(self.c.feed(INITIAL[:3] + new).writes), 1)
        self.assertFalse(self.c.feed(incoming(0, LOGIN, new)).writes)
        self.assertFalse(self.c.ready)
        self.assertFalse(self.c.feed(incoming(1, STATUS, new)).writes)
        self.assertTrue(self.c.ready)
        self.fatal(incoming(2, STATUS))

    def test_calibration_wire_and_readback(self):
        from pysesame_os3 import Endpoints

        self.active()
        for locked, unlocked in ((-90, 15), (15, -90)):
            pair = Endpoints(locked, unlocked)
            self.assertEqual(
                self.c.calibrate(pair),
                (
                    incoming(
                        0,
                        bytes([80])
                        + locked.to_bytes(2, "little", signed=True)
                        + unlocked.to_bytes(2, "little", signed=True),
                    ),
                ),
            )
            with self.assertRaises(NotReady):
                self.c.lock()
            self.assertEqual(
                self.c.feed(incoming(2, bytes([7, 80, 0]))).event,
                Reply(Command.CALIBRATE, 0),
            )
            self.assertIsNone(self.c.settings)
            settings = self.c.feed(incoming(3, bytes.fromhex("0850a6ff0f003c00"))).event
            self.assertEqual(pair.matches(settings), locked == -90)
            self.active()

    def test_invalid_calibration(self):
        from pysesame_os3 import Endpoints

        for value in (-32769, -32768, 1, 32768, True, 1.5):
            with self.assertRaises(ValueError):
                Endpoints(value, 1)
        for flags in (0, 17, 24):
            with self.assertRaises(ValueError):
                Endpoints.sample(Status(2800, 42, None, flags))
        self.assertEqual(Endpoints.sample(Status(2800, -42, None, 16)), -42)
        self.start()
        with self.assertRaises(NotReady):
            self.c.calibrate(Endpoints(0, 1))

    def test_rejected_command(self):
        self.active()
        before = self.c.status
        self.c.unlock()
        self.assertEqual(
            self.c.feed(incoming(2, bytes([7, 83, 7]))).event, Reply(Command.UNLOCK, 7)
        )
        self.assertIs(self.c.status, before)
        self.c.lock()
        self.fatal(incoming(3, bytes([7, 83, 0])))

    def test_ignored_publishes_preserve_session(self):
        for item in (19, 20, 202, 206, 250):
            for pending in (False, True):
                with self.subTest(item=item, pending=pending):
                    self.active()
                    settings = self.c.feed(incoming(2, bytes([8, 80]) + bytes(6))).event
                    before = self.c.status
                    if pending:
                        self.c.lock()
                    packet = incoming(3, bytes([8, item, 1, 0]))
                    self.assertEqual(self.c.feed(packet), Result())
                    self.assertTrue(self.c.authenticated)
                    self.assertEqual(self.c.ready, not pending)
                    self.assertIs(self.c.status, before)
                    self.assertIs(self.c.settings, settings)
                    self.assertIsInstance(
                        self.c.feed(incoming(4, STATUS)).event, Status
                    )
                    if pending:
                        reply = self.c.feed(incoming(5, bytes([7, 82, 0])))
                        self.assertEqual(reply.event, Reply(Command.LOCK, 0))
                    self.assertTrue(self.c.ready)

    def test_ignored_publish_cannot_be_replayed(self):
        self.active()
        packet = incoming(2, bytes([8, 250, 1]))
        self.assertEqual(self.c.feed(packet), Result())
        self.fatal(packet)

    def test_partial_push_blocks_command(self):
        self.active()
        frame = incoming(2, STATUS)
        self.c.feed(b"\x01" + frame[1:4])
        with self.assertRaises(NotReady):
            self.c.lock()
        self.c.feed(b"\x04" + frame[4:])
        self.assertTrue(self.c.ready)

    def test_invalid_result(self):
        self.active()
        self.c.lock()
        self.fatal(incoming(2, bytes([7, 82, 255])))

    def test_exhaustion(self):
        self.active()
        self.c._tx = 1 << 40
        with self.assertRaises(ProtocolError):
            self.c.lock()
        self.assert_closed()
