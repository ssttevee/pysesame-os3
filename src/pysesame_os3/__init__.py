"""Synchronous, transport-independent Sesame 5 OS3 client."""

import itertools
from dataclasses import dataclass, field
from enum import IntEnum
from struct import pack, unpack
from typing import Generic, TypeVar
from uuid import UUID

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
    DOOR_OPEN = 90
    DOOR_CLOSED = 91
    OPS_CONTROL = 92
    DELETE_PASSCODE = 124
    ADD_PASSCODE = 138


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
class TouchStatus:
    battery_mv: int
    cards: int
    fingerprints: int
    passcodes: int


@dataclass(frozen=True, slots=True)
class OpsDelay:
    """Raw device setting, not a countdown or contact state."""

    raw: int


@dataclass(frozen=True, slots=True)
class ContactReply:
    """Optional, possibly late; never completes an outstanding command."""

    command: Command
    result: int


@dataclass(frozen=True, slots=True)
class Result:
    event: (
        Authenticated | Status | TouchStatus | Settings | OpsDelay | ContactReply | Reply | None
    ) = None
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


_State = TypeVar("_State", Status, TouchStatus)


class _Session(Generic[_State]):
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
        self._status: _State | None = None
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
    def status(self) -> _State | None:
        return self._status

    @property
    def settings(self) -> Settings | None:
        return self._settings

    def _nonce(self, counter: int) -> bytes:
        if counter >= 1 << 40:
            self._invalidate()
            raise ProtocolError("session exhausted")
        return counter.to_bytes(9, "little") + self._token

    def _send(self, command: Command, payload: bytes) -> tuple[bytes, ...]:
        if not self.ready or self._cipher is None:
            raise NotReady("not ready for command")
        body = bytes([command]) + payload
        data = self._cipher.encrypt(self._nonce(self._tx), body, b"\x00")
        self._tx += 1
        self._pending = command
        return tuple(
            bytes([(1 if i == 0 else 0) | (4 if i + 19 >= len(data) else 0)])
            + data[i : i + 19]
            for i in range(0, len(data), 19)
        )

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
        if (
            self._pending is not None
            and len(message) == 3
            and message[2] <= 9
            and message[:2] == bytes([7, self._pending])
        ):
            reply = Reply(self._pending, message[2])
            self._pending = None
            return Result(reply)
        return self._dispatch(message)

    def _dispatch(self, message: bytes) -> Result:
        raise NotImplementedError


class TouchClient(_Session[TouchStatus]):
    """Experimental Touch family; hardware UNTESTED."""

    def __init__(self, secret: bytes, *, model: int, allow_writes: bool = False):
        if type(model) is not int or model not in (9, 10, 25, 26):
            raise ValueError("unsupported Touch model")
        self._writable = model in (9, 26) and allow_writes is True
        super().__init__(secret)

    def _digits(self, pin: str, confirm: bool) -> bytes:
        if not self._writable or confirm is not True or not self.ready:
            raise NotReady("Touch write not permitted")
        if (
            type(pin) is not str
            or not 4 <= len(pin) <= 16
            or not pin.isascii()
            or not pin.isdigit()
        ):
            raise ValueError("expected 4–16 ASCII digits")
        return bytes(ord(digit) - 48 for digit in pin)

    def add_passcode(
        self, pin: str, name_id: UUID, *, confirm: bool
    ) -> tuple[bytes, ...]:
        digits = self._digits(pin, confirm)
        if not isinstance(name_id, UUID):
            raise TypeError("expected a name UUID")
        record = (
            bytes([240, 0, len(digits)])
            + digits.ljust(16, b"\0")
            + b"\x10"
            + name_id.bytes
        )
        return self._send(Command.ADD_PASSCODE, record)

    def delete_passcode(self, pin: str, *, confirm: bool) -> tuple[bytes, ...]:
        return self._send(Command.DELETE_PASSCODE, self._digits(pin, confirm))

    def _dispatch(self, message: bytes) -> Result:
        if message[0] == 8 and message[1] not in (14, 81):
            # Never surface credential records, names, or change notifications.
            return Result()
        if message[:2] == b"\x08\x51" and len(message) == 11:
            mv, cards, fingers, codes, _ = unpack("<HhhhB", message[2:])
            if min(cards, fingers, codes) < 0:
                raise ProtocolError("invalid Touch counts")
            self._status = TouchStatus(mv, cards, fingers, codes)
            return Result(self._status)
        raise ProtocolError("unexpected Touch message")


class Client(_Session[Status]):
    def disconnect(self) -> None:
        super().disconnect()
        self._ops_delay: OpsDelay | None = None
        self._reports: dict[Command, int] = {}

    @property
    def ops_delay(self) -> OpsDelay | None:
        return self._ops_delay

    def set_ops_delay(self, seconds: int) -> tuple[bytes, ...]:
        if type(seconds) is not int or seconds != 5:
            raise ValueError("unsupported post-close delay")
        return self._send(Command.OPS_CONTROL, pack("<H", seconds))

    def report_contact(self, opened: bool) -> tuple[bytes, ...]:
        """Serialize the write externally. Normal firmware sends no reply."""
        if type(opened) is not bool:
            raise ValueError("expected a contact edge")
        item = Command.DOOR_OPEN if opened else Command.DOOR_CLOSED
        packets = self._send(item, b"")
        self._pending = None
        self._reports[item] = self._reports.get(item, 0) + 1
        return packets

    def calibrate(self, endpoints: Endpoints) -> tuple[bytes, ...]:
        return self._send(
            Command.CALIBRATE, pack("<hh", endpoints.locked, endpoints.unlocked)
        )

    def set_auto_lock(self, seconds: int) -> tuple[bytes, ...]:
        if type(seconds) is not int or seconds not in AUTO_LOCK_SECONDS:
            raise ValueError("unsupported auto-lock delay")
        return self._send(Command.AUTO_LOCK, seconds.to_bytes(2, "little"))

    def set_time(self, epoch_seconds: int) -> tuple[bytes, ...]:
        if type(epoch_seconds) is not int or not 0 <= epoch_seconds < 2**32:
            raise ValueError("expected unsigned 32-bit Unix time")
        return self._send(Command.TIME, epoch_seconds.to_bytes(4, "little"))

    def lock(self, tag: str = "") -> tuple[bytes, ...]:
        return self._command(Command.LOCK, tag)

    def unlock(self, tag: str = "") -> tuple[bytes, ...]:
        return self._command(Command.UNLOCK, tag)

    def _command(self, command: Command, tag: str) -> tuple[bytes, ...]:
        if not self.ready:
            raise NotReady("not ready for command")
        encoded = tag.encode("utf-8")
        if len(encoded) > 20:
            raise ValueError("history tag exceeds 20 bytes")
        return self._send(command, bytes([len(encoded)]) + encoded)

    def _dispatch(self, message: bytes) -> Result:
        if len(message) == 3 and message[0] == 7 and message[2] <= 9:
            for item, count in self._reports.items():
                if count and message[1] == item:
                    self._reports[item] -= 1
                    return Result(ContactReply(item, message[2]))
        # Ignore extension publishes, but never mask INITIAL or malformed known items.
        if message[0] == 8 and message[1] not in (14, 80, 81, 92):
            return Result()
        if message[:2] == b"\x08\x5c" and len(message) == 4:
            self._ops_delay = OpsDelay(int.from_bytes(message[2:], "little"))
            return Result(self._ops_delay)
        if message[:2] == b"\x08\x50" and len(message) == 8:
            self._settings = Settings(*unpack("<hhh", message[2:]))
            return Result(self._settings)
        if message[:2] == b"\x08\x51" and len(message) == 9:
            mv, target, position, flags = unpack("<HhhB", message[2:])
            self._status = Status(
                mv, position, None if target == -32768 else target, flags
            )
            return Result(self._status)
        raise ProtocolError("unexpected message")
