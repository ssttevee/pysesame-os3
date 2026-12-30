"""Synchronous, transport-independent Sesame 5 OS3 client."""

import itertools
from dataclasses import dataclass, field
from enum import IntEnum
from struct import pack, unpack

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.cmac import CMAC


@dataclass(frozen=True, slots=True)
class Advertisement:
    """Unauthenticated Sesame 5 family identity, UUID in wire order."""

    model: int
    registered: bool
    uuid: bytes = field(repr=False)


def parse_advertisement(data: bytes) -> Advertisement | None:
    """Decode the 0x055A manufacturer value (company ID already removed)."""
    if not isinstance(data, bytes) or len(data) < 19 or data[0] not in (5, 7, 16):
        return None
    uuid = data[3:19]
    if uuid in (bytes(16), b"\xff" * 16):
        return None
    # Android CHadv: one-byte model, flags at offset 2 (bit 1 is separate).
    return Advertisement(data[0], bool(data[2] & 1), uuid)


class ProtocolError(Exception):
    """Fatal wire error. Drop the connection."""


class LoginAuthenticationError(ProtocolError):
    """Login message failed authentication; not proof of an incorrect key."""


class NotReady(Exception):
    """Command not sent; no fresh status or another reply outstanding."""


# Sesame 5 presets in the Android demo's LockSettings; zero disables.
AUTO_LOCK_SECONDS = (
    0,
    3,
    5,
    7,
    10,
    15,
    30,
    60,
    120,
    180,
    240,
    300,
    600,
    900,
    1800,
    3600,
)


class Command(IntEnum):
    CALIBRATE = 80
    TIME = 8
    AUTO_LOCK = 11
    LOCK = 82
    UNLOCK = 83


@dataclass(frozen=True, slots=True)
class Reply:
    command: Command
    result: int


@dataclass(frozen=True, slots=True)
class Authenticated:
    timestamp: int


@dataclass(frozen=True, slots=True)
class Settings:
    lock_position: int
    unlock_position: int
    auto_lock_seconds: int


# OS3 per-cell millivolts, percentage (Sesame 5 curve).
_CURVE = (
    (2300, 0),
    (2400, 3),
    (2500, 7),
    (2550, 10),
    (2600, 13),
    (2700, 21),
    (2750, 32),
    (2775, 40),
    (2800, 50),
    (2825, 60),
    (2850, 70),
    (2865, 80),
    (2880, 85),
    (2895, 90),
    (2910, 95),
    (2925, 100),
)


@dataclass(frozen=True, slots=True)
class Status:
    battery_mv: int
    position: int
    target: int | None
    flags: int

    @property
    def battery_percent(self) -> int:
        mv = self.battery_mv
        if mv <= _CURVE[0][0]:
            return 0
        for (low, start), (high, end) in itertools.pairwise(_CURVE):
            if mv <= high:
                return start + (mv - low) * (end - start) // (high - low)
        return 100

    @property
    def clutch_failed(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def motor_critical(self) -> bool:
        return bool(self.flags & 0x08)

    @property
    def low_battery(self) -> bool:
        return bool(self.flags & 0x20)

    @property
    def in_lock_range(self) -> bool:
        return bool(self.flags & 2)

    @property
    def in_unlock_range(self) -> bool:
        return bool(self.flags & 4)

    @property
    def stopped(self) -> bool:
        return bool(self.flags & 16)

    @property
    def locked(self) -> bool | None:
        if self.in_lock_range == self.in_unlock_range:
            return None
        return self.in_lock_range


@dataclass(frozen=True, slots=True)
class Result:
    event: Authenticated | Status | Settings | Reply | None = None
    writes: tuple[bytes, ...] = field(default=(), repr=False)


def _position(value: int) -> int:
    if type(value) is not int or not -32768 < value <= 32767:
        raise ValueError("invalid endpoint")
    return value


@dataclass(frozen=True, slots=True)
class Endpoints:
    """Signed device units in semantic order, never sorted by angle."""

    locked: int
    unlocked: int

    def __post_init__(self) -> None:
        if _position(self.locked) == _position(self.unlocked):
            raise ValueError("identical endpoints")

    @staticmethod
    def sample(status: Status) -> int:
        if not status.stopped or status.motor_critical or status.clutch_failed:
            raise ValueError("unsafe mechanical sample")
        return _position(status.position)

    def matches(self, settings: Settings) -> bool:
        return (self.locked, self.unlocked) == (
            settings.lock_position,
            settings.unlock_position,
        )


class Client:
    def __init__(self, secret: bytes):
        if not isinstance(secret, bytes) or len(secret) != 16:
            raise ValueError("expected a 16-byte secret")
        self._secret = secret
        self._seen: set[bytes] = set()
        self.disconnect()

    def disconnect(self) -> None:
        """Forget session state; only the credential and replay guard persist."""
        self._failed = False
        self._buffer = bytearray()
        self._cipher: AESCCM | None = None
        self._token = b""
        self._rx = 0
        self._tx = 0
        self._pending: Command | None = None
        self._authenticated = False
        self._status: Status | None = None
        self._settings: Settings | None = None

    @property
    def authenticated(self) -> bool:
        return self._authenticated

    @property
    def ready(self) -> bool:
        return (
            self.authenticated
            and self._status is not None
            and self._pending is None
            and not self._buffer
        )

    @property
    def status(self) -> Status | None:
        return self._status

    @property
    def settings(self) -> Settings | None:
        return self._settings

    def _nonce(self, counter: int) -> bytes:
        if counter >= 1 << 40:
            self._invalidate()
            raise ProtocolError("session exhausted")
        return counter.to_bytes(9, "little") + self._token

    def lock(self, tag: str = "") -> tuple[bytes, ...]:
        return self._motion(Command.LOCK, tag)

    def unlock(self, tag: str = "") -> tuple[bytes, ...]:
        return self._motion(Command.UNLOCK, tag)

    def calibrate(self, endpoints: Endpoints) -> tuple[bytes, ...]:
        return self._command(
            Command.CALIBRATE, pack("<hh", endpoints.locked, endpoints.unlocked)
        )

    def set_auto_lock(self, seconds: int) -> tuple[bytes, ...]:
        if type(seconds) is not int or seconds not in AUTO_LOCK_SECONDS:
            raise ValueError("unsupported auto-lock delay")
        return self._command(Command.AUTO_LOCK, seconds.to_bytes(2, "little"))

    def set_time(self, epoch_seconds: int) -> tuple[bytes, ...]:
        if type(epoch_seconds) is not int or not 0 <= epoch_seconds < 2**32:
            raise ValueError("expected unsigned 32-bit Unix time")
        return self._command(Command.TIME, epoch_seconds.to_bytes(4, "little"))

    def _motion(self, command: Command, tag: str) -> tuple[bytes, ...]:
        encoded = tag.encode("utf-8")
        if len(encoded) > 20:
            raise ValueError("history tag exceeds 20 bytes")
        return self._command(command, bytes([len(encoded)]) + encoded)

    def _command(self, command: Command, payload: bytes) -> tuple[bytes, ...]:
        if not self.ready or self._cipher is None:
            raise NotReady("not ready for command")
        body = bytes([command]) + payload
        data = self._cipher.encrypt(self._nonce(self._tx), body, b"\x00")
        self._tx += 1
        self._pending = command
        if len(data) <= 19:
            return (b"\x05" + data,)
        return (b"\x01" + data[:19], b"\x04" + data[19:])

    def _invalidate(self) -> None:
        self.disconnect()
        self._failed = True

    def feed(self, frame: bytes) -> Result:
        """Consume exactly one notification, in wire order."""
        if self._failed:
            raise ProtocolError("disconnect required")
        try:
            return self._fragment(frame)
        except ProtocolError:
            self._invalidate()
            raise

    def _fragment(self, frame: bytes) -> Result:
        if not isinstance(frame, bytes) or not 2 <= len(frame) <= 20:
            raise ProtocolError("invalid fragment size")
        start = bool(frame[0] & 1)
        end = frame[0] >> 1
        if end > 2 or start == bool(self._buffer):
            raise ProtocolError("invalid fragment sequence")
        if len(self._buffer) + len(frame) - 1 > 256:
            raise ProtocolError("message too long")
        self._buffer.extend(frame[1:])
        if not end:
            return Result()
        data = bytes(self._buffer)
        self._buffer.clear()
        return self._receive(data, encrypted=end == 2)

    def _receive(self, data: bytes, encrypted: bool) -> Result:
        if self._cipher is None:
            if encrypted or len(data) != 6 or data[:2] != b"\x08\x0e":
                raise ProtocolError("expected initial")
            self._token = data[2:]
            if self._token in self._seen or len(self._seen) >= 65536:
                raise ProtocolError("repeated challenge or replay guard full")
            self._seen.add(self._token)
            mac = CMAC(AES(self._secret))
            mac.update(self._token)
            key = mac.finalize()
            self._cipher = AESCCM(key, tag_length=4)
            return Result(writes=(b"\x03\x02" + key[:4],))
        if not encrypted or len(data) < 6:
            raise ProtocolError("expected encrypted frame")
        # Allow a three-byte rejection or a success with a four-byte
        # timestamp, each with a four-byte tag. Other lengths are malformed.
        if not self.authenticated and len(data) not in (7, 11):
            raise ProtocolError("invalid login length")
        try:
            message = self._cipher.decrypt(self._nonce(self._rx), data, b"\x00")
        except InvalidTag:
            if not self.authenticated:
                raise LoginAuthenticationError("unauthenticated login response") from None
            raise ProtocolError("authentication failed") from None
        self._rx += 1
        if not self.authenticated:
            if len(message) != 7 or message[:3] != b"\x07\x02\x00":
                raise ProtocolError("login failed")
            self._authenticated = True
            return Result(Authenticated(int.from_bytes(message[3:], "little")))
        return self._dispatch(message)

    def _dispatch(self, message: bytes) -> Result:
        # Ignore extension publishes, but never mask INITIAL or malformed known items.
        if message[0] == 8 and message[1] not in (14, 80, 81, 92):
            return Result()
        if message[:2] == b"\x08\x5c" and len(message) == 4:
            return Result()  # optional OPS control setting; not mechanical status
        if message[:2] == b"\x08\x50" and len(message) == 8:
            self._settings = Settings(*unpack("<hhh", message[2:]))
            return Result(self._settings)
        if message[:2] == b"\x08\x51" and len(message) == 9:
            mv, target, position, flags = unpack("<HhhB", message[2:])
            self._status = Status(
                mv, position, None if target == -32768 else target, flags
            )
            return Result(self._status)
        if (
            self._pending is not None
            and len(message) == 3
            and message[2] <= 9
            and message[:2] == bytes([7, self._pending])
        ):
            reply = Reply(self._pending, message[2])
            self._pending = None
            return Result(reply)
        raise ProtocolError("unexpected message")
