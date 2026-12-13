"""Read approved firmware messages without retaining raw serial data."""

import re
import threading
from collections import deque
from uuid import uuid4

import serial
from serial.tools import list_ports

from dashboard.event_logger import EVENTS, EventBatch, utc_now


FIXED_MESSAGES = {
    "[TCP] Listening on port 9000 (STG2)": "stg2_ready",
    "[TCP] Authenticated ACK sent": "ack_sent",
    "[TCP] Authenticated ACK send failed": "ack_send_failed",
    "[MONITOR] LSB extracted": "lsb_extracted",
    "[SECURITY] NAK: Ascon authentication failed": "auth_failure",
    "[SECURITY] NAK: replayed/nonmonotonic sequence": "replay_rejected",
    "[SECURITY] NAK: challenge mismatch/replay": "replay_rejected",
    "[SECURITY] NAK: 10 second freshness deadline exceeded": "challenge_expired",
    "[SECURITY] NAK: malformed STG2 header": "malformed_frame",
    "[SECURITY] NAK: invalid BMP/stego payload": "malformed_frame",
    "[SECURITY] NAK: invalid image size": "malformed_frame",
    "[SECURITY] NAK: missing size": "malformed_frame",
    "[SECURITY] NAK: incomplete BMP": "malformed_frame",
    "[SECURITY] NAK: out of memory": "receiver_error",
    "[SECURITY] NAK: anti-replay NVS commit failed": "receiver_error",
    "[ERROR] Cannot read replay counter NVS": "receiver_error",
    "=== IoT-Steg ESP32-WROOM-32D / NIST Ascon-AEAD128 / STG2 ===": "stg2_ready",
}
INSTALL = re.compile(r"\[ASCON\] Authenticated\. Session key installed; seq=(\d{1,20}), gateway UTC=\d{1,20}", re.ASCII)
COUNTER = re.compile(r"\[SECURITY\] NVS high-water sequence: (\d{1,20})", re.ASCII)
TIMING = re.compile(r"\[MONITOR\] Decrypt seq=(\d{1,20}) us=(\d{1,10})", re.ASCII)
LISTENER = re.compile(r"\[TCP\] Listening on port \d{1,5} \(STG2\)", re.ASCII)
SERIAL_PORT = re.compile(r"COM[1-9]\d{0,3}|/dev/(?:tty(?:USB|ACM|AMA|S)\d{1,4}|serial[01])", re.ASCII)


def parse_line(line):
    """Return canonical event names, sequence and decryption duration."""
    for pattern, types in (
        (INSTALL, ("auth_success", "key_installed")),
        (COUNTER, ("counter_observed",)),
        (TIMING, ("receiver_timing",)),
    ):
        match = pattern.fullmatch(line)
        if match:
            sequence = int(match[1])
            if sequence >= 2**64:
                return (), None, {}
            measurements = {"decryption_ms": int(match[2]) / 1000} if match.lastindex == 2 else {}
            return types, sequence, measurements
    event = FIXED_MESSAGES.get(line)
    if LISTENER.fullmatch(line):
        event = "stg2_ready"
    return ((event,) if event else ()), None, {}


def available_ports():
    return sorted(item.device for item in list_ports.comports())


class SerialMonitor:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.worker = None
        self.stop = threading.Event()
        self.port = None
        self.baud = 115200
        self.state = "disconnected"
        self.firmware = "unidentified"
        self.lines = deque(maxlen=150)
        self.omitted = 0

    def snapshot(self):
        with self.lock:
            return dict(
                port=self.port, baud=self.baud, state=self.state, firmware=self.firmware,
                lines=list(self.lines), omitted=self.omitted,
            )

    def connect(self, port, baud):
        if not SERIAL_PORT.fullmatch(port) and port not in available_ports():
            raise ValueError("Choose an available serial port or enter a COM or tty device name.")
        with self.lock:
            if self.worker and self.worker.is_alive():
                raise ValueError("Disconnect the current serial reader before selecting another port.")
            self.stop.clear()
            self.port, self.baud = port, baud
            self.lines.clear()
            self.omitted = 0
            self.firmware = "unidentified"
            self.state = "connecting"
            self.worker = threading.Thread(target=self._read, args=(port, baud), daemon=True)
            self.worker.start()

    def disconnect(self):
        with self.lock:
            self.stop.set()
            if self.state != "disconnected":
                self.state = "disconnecting"

    def _read(self, port, baud):
        try:
            while not self.stop.is_set():
                try:
                    device = serial.Serial(port=None, baudrate=baud, timeout=0.25)
                    device.dtr = False
                    device.rts = False
                    device.port = port
                    device.open()
                    with device:
                        with self.lock:
                            self.state = "connected"
                        self._read_stream(device)
                except (OSError, ValueError):
                    with self.lock:
                        self.state = "retrying"
                        self.firmware = "unidentified"
                    self.stop.wait(2)
        finally:
            with self.lock:
                self.state = "disconnected"

    def _read_stream(self, device):
        batch = EventBatch("hardware", "serial", self.path)
        pending = bytearray()
        oversized = False
        while not self.stop.is_set():
            chunk = device.read(min(device.in_waiting or 1, 512))
            for byte in chunk:
                if byte == 10:
                    types, sequence, measurements = parse_line(
                        pending.decode("ascii", errors="replace").rstrip("\r"),
                    ) if not oversized else ((), None, {})
                    pending.clear()
                    oversized = False
                    if not types:
                        with self.lock:
                            self.omitted += 1
                        continue
                    if "auth_success" in types or "stg2_ready" in types:
                        with self.lock:
                            self.firmware = "STG2 log observed"
                        batch.exchange_id = uuid4().hex
                        batch.sequence = None
                    if sequence is not None:
                        batch.sequence = sequence
                    for event in types:
                        if event in {"replay_rejected", "auth_failure", "challenge_expired",
                                     "malformed_frame", "receiver_error", "lsb_extracted"}:
                            batch.sequence = None
                        batch.add(event, **measurements)
                        with self.lock:
                            self.lines.append({"timestamp": utc_now(), "message": EVENTS[event][2],
                                               "sequence": None if batch.sequence is None else str(batch.sequence),
                                               **measurements})
                    if "ack_send_failed" in types or "ack_sent" in types:
                        batch.sequence = None
                elif not oversized:
                    if len(pending) == 240:
                        pending.clear()
                        oversized = True
                    else:
                        pending.append(byte)
            batch.flush()
