# pysesame-os3

Python import: `pysesame_os3`. This replaces the local `sesame-protocol`
distribution and `sesame_protocol` import; update consumers together. No
compatibility shim or public index install is required by ha-sesame3.

MIT · Python 3.11+ · `cryptography` only. A synchronous Sans-I/O client for the Sesame 5 family OS3 lock protocol (5, 5 Pro, 5 US), using an existing local 16-byte secret. No scanner, registration, automatic time sync, polling, retries, event loop or transport. Not for cloud-authorized guest keys or OS2.

## Discovery and login failures

Pass the bytes under manufacturer ID `0x055A` (without that ID) to `parse_advertisement`.
It returns `Advertisement(model, registered, uuid)` or `None` for short data, unsupported models or placeholder IDs (all zero or all FF, a local safeguard). The UUID is 16 bytes in wire order. Discovery is unauthenticated; neither an ID nor a registration bit authorizes ownership or proves a key works.

[Android CHadv](https://github.com/CANDY-HOUSE/SesameSDK_Android_with_DemoApp/blob/cfb0426bdcf093255e9443fb8771a0012adacff4/sesameSdk/src/main/java/co/candyhouse/sesame/ble/Sesame2BleAdvertisement.kt#L29-L70) selects 5, Pro and US by byte 0 (5, 7, 16; `CHDeviceProtocols.kt` lines 53–66,114–115), checks byte 2 **bit 0**, and takes bytes 3–18. Follow that layout including nonzero byte 1 and trailing data, preserving earlier discovery compatibility. [gomalock](https://github.com/meronepy/gomalock/blob/98629d759cbfbc2999bb3395862d5a1a4dbb9615/src/gomalock/_protocol_types.py#L46-L52) instead requires exactly `<HB16s` and treats any nonzero flag byte as registered. Both agree for `07 00 01`; `07 01 00` and `07 00 02` report **unregistered** Pro here. These are synthetic cases, not firmware captures.

`LoginAuthenticationError` subclasses `ProtocolError` and identifies a failed authentication tag during login only. Malformed messages, authenticated but unexpected login replies and post-login failures remain general protocol errors. Drop the link in all cases; do not infer bad credentials from a generic error or parse the message text.

[First registration and ownership recovery](REGISTRATION.md): offline transcript validation only. No claim or reset writes.

## Experimental Touch · hardware UNTESTED

Use a separate `TouchClient(secret, model=...)` for each explicitly selected, already provisioned accessory. Same session and disconnect rules below. Models 9 (Touch Pro), 10 (Touch), 25 (Touch 2), 26 (Touch 2 Pro) accept only nine-byte status bodies: little-endian millivolts, signed card, fingerprint and passcode counts (reject negatives), trailing flags ignored. `TouchStatus` exposes only these four measurements. No lock methods, list requests, credential events, biometric enrollment, pairing or mode changes.

Read-only by default. **Protocol only**, on Pro models only, `allow_writes=True` at construction plus `confirm=True` per `add_passcode(pin, name_id, ...)` or `delete_passcode(pin, ...)` permits one outstanding operation after fresh authenticated status. The adapter must verify the target address, model and key and obtain explicit per-operation confirmation. Use 4–16 ASCII digits including leading zeros, never a hex ID. Supply a UUID for the add record's name field; no cloud name mapping is performed. Never log inputs, capture locals or retain packets. Send each returned fragment once. A matching three-byte `Reply` is acceptance/rejection, not proof of persistence. No speculative count update. On uncertainty disconnect, never retry, verify independently. Firmware limits, name interpretation and reply formats are unverified.

Independent implementation based on MIT references: [gomalock](https://github.com/meronepy/gomalock/tree/98629d759cbfbc2999bb3395862d5a1a4dbb9615/src/gomalock) `_const.py`, `_sesametouch.py` for models and counts; [kanshurichard](https://github.com/kanshurichard/ha-sesame5-ble/tree/6406c387425e6354c0049e41af5f170c97ce57ec/custom_components/sesame5_ble) `const.py`, `helpers.py` for item numbers, numeric digit bytes and input bounds; [CANDY HOUSE Android](https://github.com/CANDY-HOUSE/SesameSDK_Android_with_DemoApp/blob/70d84ae2c3f61050a57690418751a16a14309d5c/sesameSdk/src/main/java/co/candyhouse/sesame/ble/os3/biometric/capability/passcode/CHPassCodeCapableImpl.kt) for F0/00, sized zero-padded ID, UUID rather than free text, and raw ID deletion. No third-party code bundled. Synthetic fixtures only.

## Open Sensor reports (locks only)

`Client.report_contact(opened: bool)` sends bare item 90 (open) or 91 (closed).
Serialize through write completion, but do not wait for a reply. Only a detached
5 US was tested: status without an ACK. Optional `ContactReply` events are
session-scoped, possibly late and not proof of any particular edge. A nonzero
result indicates rejection. Never replay on uncertainty. These reports can
affect physical locking even after disconnect. Never send a snapshot as an edge.

`client.ops_delay` is an authenticated `OpsDelay(raw)` publish (unsigned item
92), separate from `Settings`. Only `set_ops_delay(5)` is supported. Require
explicit permission, a successful `Reply` and fresh matching readback.

## Adapter contract

Keep one `Client` per device across connections. Serialize calls and discard callbacks from old connections. Subscribe to `16860003-a5ae-9856-b6d3-dbb4c676993e` under service FD81. Feed **one notification** at a time. No packet logging: login bytes contain authentication material.

On each connection, select the **last** characteristic matching `16860002-a5ae-9856-b6d3-dbb4c676993e` under FD81. Write each returned packet once, in order, without response to that **object**, not by UUID. Some firmware exposes a duplicate first characteristic that acknowledges writes but does nothing (Android SDK `BleLink.subscribe`).

```python
from collections.abc import Callable
from pysesame_os3 import Client, Reply, Status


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

- `Client(secret: bytes)` raises `ValueError` for an invalid key shape. `feed(frame: bytes) -> Result` returns `writes: tuple[bytes, ...]` and one immutable `event` or `None` (partial frame, initial challenge or ignored extension publish). `Authenticated(timestamp)` reports the device timestamp, **not** lock availability. Wait for `client.status is not None` on this connection. `client.authenticated` and `client.ready` are different.
- `Settings(lock_position, unlock_position, auto_lock_seconds)` and `Status(battery_mv, position, target, flags)` are also available as `client.settings` and `client.status`. Signed positions use device units; target `-32768` becomes `None`. `battery_mv` is the raw per-cell value; `battery_percent` is a clamped, interpolated integer estimate. `in_lock_range` and `in_unlock_range` are independent. `locked: bool | None` is unknown for both or neither. `stopped` exposes the stop bit. Every status push produces a new event, even without a command or a change.
- Only on explicit user intent, call `client.lock(tag)` or `client.unlock(tag)` and write the returned `tuple[bytes, ...]`. Optional history tag defaults to `""`, max 20 UTF-8 bytes (`ValueError` otherwise). `NotReady` means no command generated: need authenticated status, no partial packet and no pending reply. `Reply(command: Command, result: int)` matches `Command.LOCK` or `Command.UNLOCK`; zero means accepted, nonzero rejected. It releases the reply slot but **never** updates status.
- The adapter must serialize through physical confirmation, not just until `ready` returns. Track a per-connection notification sequence at dispatch. Require both acceptance and a new matching unambiguous `Status` after dispatch (allow either order); never use cached status or target as confirmation. Bound login, reassembly, reply and confirmation waits. On lost writes, timeout, link loss or `ProtocolError`, invalidate availability, discard queued work, close the link and call `disconnect()` before reconnecting. Do not resend. Fatal input clears state immediately and latches failure until reset.
- RX accepts 1–19 payload bytes per fragment, 256 assembled bytes maximum. Only initial is plaintext. After login, authenticated publishes for unsupported items consume the RX counter without emitting an event or changing cached state or pending commands. Invalid lengths for known items, repeated INITIAL, unknown opcodes, unexpected replies and authentication failures invalidate the session.
- Session counters are independent and capped at 40 bits. Repeated challenges are refused within a client lifetime, including across resets (65,536 distinct challenge limit, then fail closed). There is no persistent replay store across process restarts or different clients. This implements the device wire format, not a new security protocol.

## Manual endpoint calibration

Use `Endpoints.sample(status)` on fresh, stopped, fault-free manual pushes from one connection. Capture locked then unlocked, checking age and session in the adapter. `Endpoints(locked, unlocked)` rejects equal or non-int16 values and conservatively excludes the no-target sentinel −32768. Preserve either direction. Only after confirmation send `client.calibrate(pair)` **once**. Require `Reply(Command.CALIBRATE, 0)` and verify `pair.matches(settings)` on a new authenticated settings publish (e.g. reconnect for login settings). Never infer readback from the ACK, cached settings or range flags. Disconnect on uncertainty; don't replay.

Android SDK cfb0426 `SesameProtocols.kt:40`, `CHSesame5Device.kt:27–40,142–143` and gomalock 98629d7 `_const.py:117`, `_sesame5.py:94–96,222–233` agree: encrypted item 80 + two little-endian signed shorts, locked first, no tag or timer. Android updates its local cache on ACK; neither reference establishes an immediate echo. The six-byte settings publish includes the timer, which this command does not write.

## Explicit configuration

`set_auto_lock(seconds)` (item 11, little-endian Int16) accepts only the [Android demo presets](https://github.com/CANDY-HOUSE/SesameSDK_Android_with_DemoApp/blob/cfb0426bdcf093255e9443fb8771a0012adacff4/sesameApp/src/main/java/co/candyhouse/app/ble/LockSettings.kt#L111-L115) in `AUTO_LOCK_SECONDS`, including 0 for off. These are app choices, not an assertion about firmware limits. [Sesame 5](https://github.com/CANDY-HOUSE/SesameSDK_iOS_with_DemoApp/blob/73ab5c103531b2d09597396b77a9456cf76f8de2/Sources/SesameSDK/Ble/SesameOS3/Sesame5/CHSesame5Device.swift#L98-L108) sends only the delay. An accepted `Command.AUTO_LOCK` reply does not update settings. Require a fresh matching item 80 publish for readback; the SDK does not promise an immediate push. Preserve unknown raw values, never interpret them as disabled.

`set_time(epoch_seconds)` (item 8, little-endian UInt32 Unix seconds) accepts an explicit host timestamp, not local wall time or milliseconds. The [Android OS3 lock client](https://github.com/CANDY-HOUSE/SesameSDK_Android_with_DemoApp/blob/cfb0426bdcf093255e9443fb8771a0012adacff4/sesameSdk/src/main/java/co/candyhouse/sesame/ble/os3/base/CHSesameOS3LockBase.kt#L119-L124) corrects drift over three seconds at login. This library never initiates sync. `Command.TIME` success reports acceptance only. Both setters use the same readiness, packet and reply rules as motion commands and raise `ValueError` on invalid input.

## Sesame 5 mechanical flags

Byte 6 of the seven-byte status is a bit field, not a result code.
[CANDY HOUSE ESP32 SDK, ssm.h:29–40](https://github.com/CANDY-HOUSE/SesameSDK_ESP32_with_DemoApp/blob/3ee9ceb9a392bf1cfabdd9608034523d3cdf2ff8/main/sesame/ssm.h#L29-L40)
and [core v0.50.0, mecha_status_5_t](https://github.com/homy-newfs8/libsesame3bt-core/blob/639f7f35f4a4f6cc37437daadf2b97e31ac52b00/lib/libsesame3bt-core/include/Sesame.h#L236-L247)
agree on the layout. Core's `include/libsesame3bt/ClientCore.h:140–156` exposes the three flags separately.

- `0x08` `motor_critical`: the SDK describes a lock/unlock operation timing out and the motor stopping. This is a device-reported fault, not proof of a particular obstruction. `0x10` `stopped` alone means unchanged angle, not failure.
- `0x01` `clutch_failed`: core and SDK name the bit, but the SDK marks the solenoid indication unused. Expose it raw. Conservatively withhold command confirmation when set; don't diagnose a jam from it.
- `0x20` `low_battery`: core calls it battery critical. The SDK comments <5 V; don't apply that threshold to per-cell readings or infer this bit from percentage. It does not veto success.

`0x02` and `0x04` remain independent endpoints. Android `CHSesame5.kt:23–28` reads only the lock bit; [iOS CHSesame5Device.swift](https://github.com/CANDY-HOUSE/SesameSDK_iOS_with_DemoApp/blob/73ab5c103531b2d09597396b77a9456cf76f8de2/Sources/SesameSDK/Ble/SesameOS3/Sesame5/CHSesame5Device.swift#L173-L178) reads both. Neither establishes fault lifetime or command attribution. `0x03` and `0x0a` both report locked, but neither confirms motion. Adapters should remember fault indications throughout an in-flight command, even if another push clears them before acceptance. A host timeout alone leaves the outcome unknown.

## Reproduce

From this checkout in a virtual environment with pip:

```sh
python -m pip install cryptography
PYTHONPATH=src python -m unittest discover -s tests
sh tools/check-wheel.sh
# In the consuming environment:
python -m pip install dist/pysesame_os3-0.6.0-py3-none-any.whl
```

For the reproducible lab wheel use Python 3.14, setuptools 84.2.1 and build 1.6.1 in a clean environment: `SOURCE_DATE_EPOCH=1700000000 python -m build --wheel --no-isolation`.

The wheel check builds locally, installs into a new venv, checks dependencies and the typing marker, and runs the tests with isolated imports. No public package release assumed.

`tests/trace.json` is synthetic, not a device capture. Reproduce with a **separate** interpreter containing [gomalock 98629d7](https://github.com/meronepy/gomalock/tree/98629d759cbfbc2999bb3395862d5a1a4dbb9615):

```sh
"$GOMA_PYTHON" -B tools/reference.py | diff -u tests/trace.json -
```

The generator runs gomalock's login, command, framing, decryption and status decoder against in-memory GATT. A synthetic peer constructs response/push bodies and uses gomalock's PyCryptodome cipher; package tests compare exact login and command packets and consume the sequential encrypted notifications. Neither the generator nor gomalock ships in the wheel. Wire references: [libsesame3bt-core v0.50.0](https://github.com/homy-newfs8/libsesame3bt-core/tree/v0.50.0/lib/libsesame3bt-core) (`os3.cpp`, `os3_iv.cpp`, `transport.*`, `Sesame.h`, `ClientCore.h`, `ServerCoreImpl.cpp`) and [CANDY HOUSE Android SDK cfb0426](https://github.com/CANDY-HOUSE/SesameSDK_Android_with_DemoApp/tree/cfb0426bdcf093255e9443fb8771a0012adacff4/sesameSdk/src/main/java/co/candyhouse/sesame/ble/os3) (`CHSesameOS3LockBase`, `CHSesame5`, `CHSesame5Device`). No hardware or firmware variants tested.
