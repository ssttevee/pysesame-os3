"""Independent P-256 fixture from RFC 5903 section 8.1, not a lock capture."""

import unittest

from cryptography.hazmat.primitives.asymmetric import ec

from sesame_protocol import ProtocolError

INITIAL = bytes.fromhex("080e11223344")
REQUEST = bytes.fromhex(
    "01"
    "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180"
    "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3"
    "fa89b85f"
)
RESPONSE = bytes.fromhex(
    "070100"
    "b80b0080000010"
    "000000000000"
    "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63"
    "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB"
)


class Registration(unittest.TestCase):
    def setUp(self):
        self.key = ec.derive_private_key(
            0xC88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433,
            ec.SECP256R1(),
        )

    def test_complete_exchange(self):
        from sesame_protocol.registration import recover_candidate

        result = recover_candidate(self.key, INITIAL, REQUEST, RESPONSE)
        self.assertEqual(result.hex(), "d6840f6b42f6edafd13116e0e1256520")

    def test_incomplete_rejected_or_wrong_exchange(self):
        from sesame_protocol.registration import recover_candidate

        for key, initial, request, response in (
            (self.key, INITIAL[:-1], REQUEST, RESPONSE),
            (self.key, INITIAL, REQUEST[:-1], RESPONSE),
            (ec.generate_private_key(ec.SECP256R1()), INITIAL, REQUEST, RESPONSE),
            (ec.generate_private_key(ec.SECP384R1()), INITIAL, REQUEST, RESPONSE),
            *(
                (self.key, INITIAL, REQUEST, value)
                for value in (
                    b"",
                    RESPONSE[:-1],
                    RESPONSE + b"\0",
                    b"\x07\x01\x03" + RESPONSE[3:],
                    b"\x07\x02" + RESPONSE[2:],
                    RESPONSE[:16] + bytes(64),
                )
            ),
        ):
            with self.assertRaisesRegex(
                ProtocolError, "^invalid registration exchange$"
            ):
                recover_candidate(key, initial, request, response)
