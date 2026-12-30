# sesame-protocol

MIT · Python 3.11+ · `cryptography` only. A synchronous Sans-I/O client for the Sesame 5 family OS3 lock protocol (5, 5 Pro, 5 US), using an existing local 16-byte secret. No scanner, registration, time sync, polling, retries, event loop or transport. Not for cloud-authorized guest keys or OS2.

## Adapter contract

Keep one `Client` per device across connections. Serialize calls and discard callbacks from old connections. Subscribe to `16860003-a5ae-9856-b6d3-dbb4c676993e` under service FD81. Feed **one notification** at a time. No packet logging: login bytes contain authentication material.

On each connection, select the **last** characteristic matching `16860002-a5ae-9856-b6d3-dbb4c676993e` under FD81. Write each returned packet once, in order, without response to that **object**, not by UUID. Some firmware exposes a duplicate first characteristic that acknowledges writes but does nothing (Android SDK `BleLink.subscribe`).

```python
from collections.abc import Callable
from sesame_protocol import Client, Reply, Status


def example(secret: bytes, notifications: list[bytes], write: Callable[[bytes], None]) -> None:
    client = Client(secret)
    try:
        for frame in notifications:
            result = client.feed(bytes(frame))
            for packet in result.writes:  # includes login when challenged
                write(packet)
            event = result.event
            if isinstance(event, Status):
                print(event.locked, event.battery_percent)
            elif isinstance(event, Reply):
                print(event.command.name, event.result)  # not physical state
    finally:
        client.disconnect()  # the adapter also closes the actual link
```

- `Client(secret: bytes)` raises `ValueError` for an invalid key shape. `feed(frame: bytes) -> Result` returns `writes: tuple[bytes, ...]` and one immutable `event` or `None` (partial frame, initial challenge or ignored publish such as the two-byte OPS setting). `Authenticated(timestamp)` reports the device timestamp, **not** lock availability. Wait for `client.status is not None` on this connection. `client.authenticated` and `client.ready` are different.
- `Settings(lock_position, unlock_position, auto_lock_seconds)` and `Status(battery_mv, position, target, flags)` are also available as `client.settings` and `client.status`. Signed positions use device units; target `-32768` becomes `None`. `battery_mv` is the raw per-cell value; `battery_percent` is a clamped, interpolated integer estimate. `in_lock_range` and `in_unlock_range` are independent. `locked: bool | None` is unknown for both or neither. `stopped` exposes the stop bit. Every status push produces a new event, even without a command or a change.
- Only on explicit user intent, call `client.lock(tag)` or `client.unlock(tag)` and write the returned `tuple[bytes, ...]`. Optional history tag defaults to `""`, max 20 UTF-8 bytes (`ValueError` otherwise). `NotReady` means no command generated: need authenticated status, no partial packet and no pending reply. `Reply(command: Command, result: int)` matches `Command.LOCK` or `Command.UNLOCK`; zero means accepted, nonzero rejected. It releases the reply slot but **never** updates status.
- The adapter must serialize through physical confirmation, not just until `ready` returns. Track a per-connection notification sequence at dispatch. Require both acceptance and a new matching unambiguous `Status` after dispatch (allow either order); never use cached status or target as confirmation. Bound login, reassembly, reply and confirmation waits. On lost writes, timeout, link loss or `ProtocolError`, invalidate availability, discard queued work, close the link and call `disconnect()` before reconnecting. Do not resend. Fatal input clears state immediately and latches failure until reset.
- RX accepts 1–19 payload bytes per fragment, 256 assembled bytes maximum. Only initial is plaintext. After login, authenticated publishes for unsupported items consume the RX counter without emitting an event or changing cached state or pending commands. Invalid lengths for known items, repeated INITIAL, unknown opcodes, unexpected replies and authentication failures invalidate the session.
- Session counters are independent and capped at 40 bits. Repeated challenges are refused within a client lifetime, including across resets (65,536 distinct challenge limit, then fail closed). There is no persistent replay store across process restarts or different clients. This implements the device wire format, not a new security protocol.

## Reproduce

From this checkout in a virtual environment with pip:

```sh
python -m pip install cryptography
PYTHONPATH=src python -m unittest discover -s tests
sh tools/check-wheel.sh
# In the consuming environment:
python -m pip install /opt/data/projects/sesame-protocol/dist/sesame_protocol-0.1.0-py3-none-any.whl
```

The wheel check builds locally, installs into a new venv, checks dependencies and the typing marker, and runs the tests with isolated imports. No public package release assumed.

`tests/trace.json` is synthetic, not a device capture. Reproduce with a **separate** interpreter containing [gomalock 98629d7](https://github.com/meronepy/gomalock/tree/98629d759cbfbc2999bb3395862d5a1a4dbb9615):

```sh
"$GOMA_PYTHON" -B tools/reference.py | diff -u tests/trace.json -
```

The generator runs gomalock's login, command, framing, decryption and status decoder against in-memory GATT. A synthetic peer constructs response/push bodies and uses gomalock's PyCryptodome cipher; package tests compare exact login and command packets and consume the sequential encrypted notifications. Neither the generator nor gomalock ships in the wheel. Wire references: [libsesame3bt-core v0.50.0](https://github.com/homy-newfs8/libsesame3bt-core/tree/v0.50.0/lib/libsesame3bt-core) (`os3.cpp`, `os3_iv.cpp`, `transport.*`, `Sesame.h`, `ClientCore.h`, `ServerCoreImpl.cpp`) and [CANDY HOUSE Android SDK cfb0426](https://github.com/CANDY-HOUSE/SesameSDK_Android_with_DemoApp/tree/cfb0426bdcf093255e9443fb8771a0012adacff4/sesameSdk/src/main/java/co/candyhouse/sesame/ble/os3) (`CHSesameOS3LockBase`, `CHSesame5`, `CHSesame5Device`). No hardware or firmware variants tested.
