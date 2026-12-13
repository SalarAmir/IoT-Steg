"""TEL2 wire format and connection-scoped state for the STG2 extension."""

import hashlib
import hmac
import struct
import time
from dataclasses import dataclass

from gateway.ascon_aead128 import decrypt, encrypt
from gateway.protocol_v2 import RECEIVER_ID, SENDER_ID

MAGIC = b"TEL2"
REQUEST = 1
READING = 2
HEADER = struct.Struct(">4sBHHQQ")
NONCE = struct.Struct(">QQ")
SENSOR = struct.Struct(">hHHQQ")
TAG_SIZE = 16
REQUEST_SIZE = HEADER.size + TAG_SIZE
READING_SIZE = REQUEST_SIZE + SENSOR.size
MAX_SAMPLES = 60
MAX_INTERVAL = 10
FRAME_TIMEOUT = 12
MAX_TIMESTAMP_MS = 253402300799999  # End of year 9999 in UTC.
CONTEXT = b"IoT-Steg/STG2/TEL2/"


class TelemetryRejected(ValueError):
    """A fixed event name, without any received or decrypted bytes."""

    def __init__(self, event_type):
        super().__init__(event_type)
        self.event_type = event_type


@dataclass(frozen=True)
class Collection:
    samples: int = 10
    interval: float = 2

    def __post_init__(self):
        if type(self.samples) is not int or not 1 <= self.samples <= MAX_SAMPLES:
            raise ValueError(f"Telemetry samples must be from 1 to {MAX_SAMPLES}.")
        if type(self.interval) not in (int, float) or not 0 <= self.interval <= MAX_INTERVAL:
            raise ValueError(f"Telemetry interval must be from 0 to {MAX_INTERVAL} seconds.")


@dataclass(frozen=True)
class SensorReading:
    temperature_centi: int
    humidity_centi: int
    voltage_mv: int
    uptime_seconds: int
    timestamp_ms: int

    def encode(self):
        return SENSOR.pack(self.temperature_centi, self.humidity_centi, self.voltage_mv,
                           self.uptime_seconds, self.timestamp_ms)

    @classmethod
    def decode(cls, payload):
        reading = cls(*SENSOR.unpack(payload))
        if not (-4000 <= reading.temperature_centi <= 12500
                and reading.humidity_centi <= 10000 and reading.voltage_mv <= 6000
                and reading.uptime_seconds < 2**53
                and 0 < reading.timestamp_ms <= MAX_TIMESTAMP_MS):
            raise TelemetryRejected("telemetry_malformed")
        return reading


def _derive_key(session_key, challenge, label):
    """RFC 5869 HKDF-SHA256 with one expansion block and a 16-byte output."""
    extracted = hmac.new(challenge, session_key, hashlib.sha256).digest()
    return hmac.new(extracted, CONTEXT + label + b"\x01", hashlib.sha256).digest()[:16]


class Session:
    """Memory-only keys and counters, invalidated when the TCP connection ends."""

    def __init__(self, session_key, challenge, sequence, *, receiver=False):
        if len(session_key) != 16 or len(challenge) != 16 or not 0 < sequence < 2**64:
            raise ValueError("Invalid STG2 session parameters.")
        self.device_id = RECEIVER_ID
        self.sequence = sequence
        self.established_at = None
        self.counter = 0
        self.last_reading = None
        self._session_key = session_key
        self._challenge = challenge
        self._receiver = receiver
        self._keys = {}
        self._pending = False

    @property
    def confirmed(self):
        return self.established_at is not None and self._session_key is not None

    def confirm(self):
        if self._session_key is None:
            raise RuntimeError("The session is closed.")
        if not self.confirmed:
            self.established_at = time.time_ns() // 1_000_000

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self._session_key = None
        self._challenge = None
        self._keys.clear()
        self._pending = False
        self.last_reading = None

    def _key(self, kind):
        if not self.confirmed:
            raise TelemetryRejected("telemetry_wrong_session")
        if kind not in self._keys:
            label = b"request" if kind == REQUEST else b"reading"
            self._keys[kind] = _derive_key(self._session_key, self._challenge, label)
        return self._keys[kind]

    def _encode(self, kind, payload):
        counter = self.counter + 1
        sender, receiver = _devices(kind)
        header = HEADER.pack(MAGIC, kind, sender, receiver, self.sequence, counter)
        return header + encrypt(self._key(kind), NONCE.pack(self.sequence, counter), header, payload)

    def _decode(self, frame, kind):
        key = self._key(kind)
        expected = REQUEST_SIZE if kind == REQUEST else READING_SIZE
        if len(frame) != expected:
            raise TelemetryRejected("telemetry_malformed")
        header = frame[:HEADER.size]
        magic, message_type, sender, receiver, sequence, counter = HEADER.unpack(header)
        if magic != MAGIC or message_type != kind:
            raise TelemetryRejected("telemetry_malformed")
        if (sender, receiver) != _devices(kind):
            raise TelemetryRejected("telemetry_wrong_device")
        if sequence != self.sequence:
            raise TelemetryRejected("telemetry_wrong_session")
        try:
            payload = decrypt(key, NONCE.pack(sequence, counter), header, frame[HEADER.size:])
        except ValueError:
            raise TelemetryRejected("telemetry_auth_failure") from None
        if counter <= self.counter:
            raise TelemetryRejected("telemetry_replay_rejected")
        if counter != self.counter + 1:
            raise TelemetryRejected("telemetry_unexpected_counter")
        return payload

    def request(self):
        if self._receiver:
            raise RuntimeError("Only the gateway requests telemetry.")
        if self._pending:
            raise RuntimeError("A telemetry request is already outstanding.")
        frame = self._encode(REQUEST, b"")
        self._pending = True
        return frame

    def respond(self, request, sample):
        if not self._receiver:
            raise RuntimeError("Only the receiver produces telemetry.")
        self._decode(request, REQUEST)
        response = self._encode(READING, sample().encode())
        self.counter += 1
        return response

    def accept(self, response):
        if self._receiver:
            raise RuntimeError("Only the gateway validates telemetry readings.")
        reading = SensorReading.decode(self._decode(response, READING))
        if not self._pending:
            raise TelemetryRejected("telemetry_unexpected_counter")
        self.counter += 1
        self._pending = False
        self.last_reading = reading
        return reading


def _devices(kind):
    return (SENDER_ID, RECEIVER_ID) if kind == REQUEST else (RECEIVER_ID, SENDER_ID)


def read_frame(sock, size):
    """Read exactly one fixed-size frame. At a frame boundary EOF is normal."""
    frame = bytearray()
    deadline = time.monotonic() + FRAME_TIMEOUT
    original_timeout = sock.gettimeout()
    try:
        while len(frame) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Telemetry frame deadline exceeded.")
            sock.settimeout(remaining)
            chunk = sock.recv(size - len(frame))
            if not chunk:
                if frame:
                    raise TelemetryRejected("telemetry_malformed")
                return None
            frame.extend(chunk)
        return bytes(frame)
    except TimeoutError:
        if frame:
            raise TelemetryRejected("telemetry_malformed") from None
        raise
    finally:
        sock.settimeout(original_timeout)
