"""Allowlisted metadata only. Record in memory during the protocol handshake."""

import logging
import math
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from dashboard.database import EVENT_COLUMNS, connect, database_path, initialize

EVENTS = {
    "tcp_connecting": ("info", "pending", "Gateway attempted to open a TCP connection."),
    "tcp_connected": ("info", "observed", "TCP connection established."),
    "tcp_closed": ("info", "observed", "Gateway closed the exchange socket."),
    "tcp_unavailable": ("warning", "failed", "TCP connection could not be established."),
    "stg2_ready": ("info", "observed", "Receiver announced the STG2 protocol."),
    "incompatible_receiver": ("warning", "failed", "Receiver did not provide an STG2 challenge."),
    "stg2_greeting_missing": ("warning", "failed", "TCP connected, but the STG2 greeting was incomplete or timed out."),
    "session_generated": ("info", "pending", "Gateway generated a candidate session key."),
    "ascon_encrypted": ("info", "observed", "Gateway encrypted the candidate session key with Ascon."),
    "lsb_embedded": ("info", "observed", "Gateway embedded the STG2 frame in a BMP."),
    "quality_pass": ("success", "passed", "Image met the PSNR and SSIM thresholds."),
    "quality_fail": ("warning", "failed", "Image fell below the PSNR or SSIM threshold."),
    "image_sent": ("info", "observed", "Gateway transmitted the stego image."),
    "lsb_extracted": ("info", "observed", "Receiver extracted an STG2 frame."),
    "auth_success": ("success", "passed", "Receiver authenticated the STG2 frame."),
    "auth_failure": ("error", "rejected", "Receiver rejected Ascon authentication."),
    "key_installed": ("success", "installed", "Receiver reported installing the session key."),
    "mock_session_accepted": ("success", "accepted", "Mock receiver accepted the session for this exchange."),
    "counter_observed": ("info", "observed", "Receiver reported its stored sequence counter."),
    "replay_rejected": ("error", "rejected", "Receiver rejected a challenge or sequence replay."),
    "challenge_expired": ("warning", "rejected", "Receiver reported an expired challenge."),
    "malformed_frame": ("error", "rejected", "Receiver rejected invalid framing or image data."),
    "receiver_error": ("warning", "failed", "Receiver reported a transport, storage, or resource error."),
    "receiver_timing": ("info", "measured", "Receiver reported its Ascon decryption duration."),
    "ack_sent": ("success", "sent", "Receiver reported sending an authenticated ACK."),
    "ack_send_failed": ("warning", "failed", "Receiver reported an ACK send failure."),
    "ack_verified": ("success", "confirmed", "Gateway cryptographically verified the receiver ACK."),
    "ack_invalid": ("error", "failed", "Gateway could not authenticate the receiver ACK."),
    "ack_timeout": ("warning", "failed", "Gateway timed out awaiting the receiver ACK."),
    "nak": ("warning", "rejected", "Gateway received an unauthenticated NAK. Reason unavailable."),
    "rotation_success": ("success", "confirmed", "Gateway confirmed the session rotation."),
    "rotation_failure": ("error", "failed", "Gateway could not confirm the session rotation."),
    "telemetry_started": ("info", "observed", "Gateway started telemetry on an ACK-confirmed STG2 session."),
    "telemetry_requested": ("info", "sent", "Gateway sent an authenticated TEL2 request."),
    "telemetry_sampled": ("info", "observed", "Mock receiver produced a simulated sensor sample."),
    "telemetry_closed": ("info", "observed", "Gateway closed the telemetry session."),
    "telemetry_encrypted": ("info", "observed", "Mock receiver encrypted a simulated sensor reading."),
    "telemetry_transmitted": ("info", "sent", "Mock receiver sent an encrypted sensor reading."),
    "telemetry_authenticated": ("success", "accepted", "Gateway authenticated and validated a simulated sensor reading."),
    "telemetry_auth_failure": ("error", "rejected", "Telemetry authentication tag verification failed."),
    "telemetry_replay_rejected": ("error", "rejected", "Telemetry counter replay was rejected."),
    "telemetry_wrong_session": ("warning", "rejected", "Telemetry did not match the confirmed STG2 session."),
    "telemetry_wrong_device": ("warning", "rejected", "Telemetry sender or receiver identity did not match."),
    "telemetry_unexpected_counter": ("warning", "rejected", "Telemetry counter did not match the next request."),
    "telemetry_malformed": ("warning", "rejected", "Telemetry frame or sensor values were invalid."),
    "telemetry_transport_error": ("warning", "failed", "Telemetry ended before a complete response could be received."),
    "test_valid": ("success", "passed", "Test case: valid exchange returned a verified ACK."),
    "test_replay": ("success", "passed", "Test case: replayed image received a NAK; reason unverified."),
    "test_tamper": ("success", "passed", "Test case: modified image received a NAK; reason unverified."),
    "test_sequence": ("success", "passed", "Test case: old sequence received a NAK; reason unverified."),
    "test_failed": ("error", "failed", "A controlled STG2 regression test failed."),
    "test_passed": ("success", "passed", "Offline STG2 security regression suite passed."),
    "test_frame_validation": ("success", "passed", "Offline frame regression verified tamper and replay rejection."),
    "test_replay_validation": ("success", "passed", "Offline mock regression verified replay rejection."),
    "test_freshness_validation": ("success", "passed", "Offline mock regression verified challenge expiration."),
}
MEASUREMENTS = EVENT_COLUMNS[10:-1]


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class EventBatch:
    def __init__(self, source, observer, path=None):
        if source not in {"mock", "hardware"} or observer not in {
            "gateway", "mock_receiver", "serial", "controlled_test",
        }:
            raise ValueError("Invalid event provenance")
        self.source = source
        self.observer = observer
        self.path = database_path() if path is None else Path(path)
        self.exchange_id = uuid4().hex
        self.sequence = None
        self.endpoint = None
        self.rows = []

    def add(self, event_type, **measurements):
        severity, outcome, description = EVENTS[event_type]
        sequence = self.sequence
        if type(sequence) is not int or not 0 <= sequence < 2**64:
            sequence = None
        values = []
        for field in MEASUREMENTS:
            value = measurements.get(field)
            if type(value) not in (float, int) or not math.isfinite(value):
                value = None
            values.append(value)
        self.rows.append((
            utc_now(), "EDGE-01", event_type, severity, outcome, description,
            None if sequence is None else str(sequence), self.exchange_id,
            self.source, self.observer, *values, self.endpoint,
        ))

    def flush(self, *, reading=None):
        """Persist a batch and its optional validated reading as one transaction."""
        if not self.rows:
            return
        try:
            if not self.path.exists():
                initialize(self.path)
            columns = ", ".join(EVENT_COLUMNS)
            placeholders = ", ".join("?" for _ in EVENT_COLUMNS)
            statement = f"INSERT INTO events ({columns}) VALUES ({placeholders})"
            try:
                self._insert(statement, reading)
            except sqlite3.OperationalError as exc:
                if str(exc) not in {"no such table: events", "no such table: telemetry_readings"}:
                    raise
                initialize(self.path)
                self._insert(statement, reading)
        except (sqlite3.Error, OSError):
            logging.getLogger(__name__).warning("STG2 monitoring events could not be saved.")
        finally:
            self.rows.clear()

    def _insert(self, statement, reading):
        with connect(self.path) as db:
            db.executemany(statement, self.rows)
            if reading is not None:
                db.execute("""
                    INSERT INTO telemetry_readings (
                        endpoint, device_id, sequence, message_counter, session_established_ms,
                        reading_timestamp_ms, temperature_centi, humidity_centi, voltage_mv, uptime_seconds
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, reading)
