import unittest

from sesame_protocol import Advertisement, parse_advertisement

UUID = bytes(range(16))


class Advertisements(unittest.TestCase):
    def test_sdk_layout(self):
        for model in (5, 7, 16):
            for reserved, flags in ((0, 0), (0, 1), (1, 0), (1, 3), (0, 2), (0, 0x80)):
                with self.subTest(model=model, reserved=reserved, flags=flags):
                    data = bytes([model, reserved, flags]) + UUID
                    expected = Advertisement(model, bool(flags & 1), UUID)
                    self.assertEqual(parse_advertisement(data), expected)
                    self.assertEqual(parse_advertisement(data + b"extra"), expected)
                    self.assertNotIn(repr(UUID), repr(expected))

    def test_invalid(self):
        valid = bytes([5, 0, 1]) + UUID
        for data in (None, "x" * 19, valid[:-1], b"", bytes([8, 0, 1]) + UUID,
                     valid[:3] + bytes(16), valid[:3] + b"\xff" * 16):
            self.assertIsNone(parse_advertisement(data))
