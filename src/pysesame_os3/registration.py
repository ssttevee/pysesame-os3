"""Offline OS3 registration transcript validation. No registration writes."""

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import ProtocolError


def recover_candidate(
    key: ec.EllipticCurvePrivateKey, initial: bytes, request: bytes, response: bytes
) -> bytes:
    """Check complete Android-format plaintext PDUs and derive a candidate key.

    These PDUs are unauthenticated. They cannot establish device identity or
    ownership. The caller must independently verify a fresh login and status.
    A missing response cannot be reconstructed from a saved client key.
    """
    error = "invalid registration exchange"
    if (
        not isinstance(key.curve, ec.SECP256R1)
        or not all(isinstance(pdu, bytes) for pdu in (initial, request, response))
        or len(initial) != 6
        or initial[:2] != b"\x08\x0e"
        or len(request) != 69  # item, raw public point, uint32 Unix seconds
        or request[0] != 1
        or len(response) != 80  # response, item, success, status, settings, point
        or response[:3] != b"\x07\x01\x00"
    ):
        raise ProtocolError(error)
    public = key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint
    )
    if request[1:65] != public[1:]:
        raise ProtocolError(error)
    try:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(
            key.curve, b"\x04" + response[16:]
        )
        return key.exchange(ec.ECDH(), peer)[:16]
    except ValueError:
        raise ProtocolError(error) from None
