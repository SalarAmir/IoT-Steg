"""Python mock of the ESP32 v2 challenge/ACK protocol (testing only).

Unlike the ESP32, this mock stores anti-replay sequence only in process RAM.
"""
import argparse
import secrets
import socket
import struct
import time
from dashboard.event_logger import EventBatch
from gateway.protocol_v2 import (CHALLENGE_MAGIC, create_ack, verify_frame)
from gateway.stego_v2 import extract_bytes
from gateway.telemetry import MAX_SAMPLES, REQUEST_SIZE, Session, TelemetryRejected, read_frame
from simulation.virtual_sensor import VirtualSensor


def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        data = sock.recv(n - len(out))
        if not data:
            raise ConnectionError("Unexpected EOF")
        out.extend(data)
    return bytes(out)


REJECTIONS = {
    "Freshness timeout": "challenge_expired",
    "Replay challenge mismatch": "replay_rejected",
    "Replay sequence counter": "replay_rejected",
    "Ascon authentication failed": "auth_failure",
}


class MockReceiver:
    def __init__(self, *, monitor=False, monitor_db=None):
        self.last_counter = 0
        self.last_frame = None
        self.received = 0
        self.monitor = monitor
        self.monitor_db = monitor_db
        self.sensor = VirtualSensor()

    def serve_connection(self, conn, *, freshness=10):
        events = EventBatch("mock", "mock_receiver", self.monitor_db)
        try:
            self._serve_connection(conn, freshness, events)
        finally:
            if self.monitor:
                events.flush()

    def _serve_connection(self, conn, freshness, events):
        events.add("tcp_connected")
        conn.settimeout(12)
        challenge = secrets.token_bytes(16)
        started = time.monotonic()
        try:
            conn.sendall(CHALLENGE_MAGIC + challenge)
            n = struct.unpack("!I", recv_exact(conn, 4))[0]
            if not 54 <= n <= 65536:
                raise ValueError("Bad image size")
            image = recv_exact(conn, n)
            if time.monotonic() - started > freshness:
                raise ValueError("Freshness timeout")
            frame = extract_bytes(image)
            events.add("lsb_extracted")
            timings = {}
            session_key, seq, header = verify_frame(
                frame, challenge, last_counter=self.last_counter, timings=timings,
            )
            events.sequence = seq
            events.add("auth_success", **timings)
            self.last_counter = seq
            self.received += 1
            self.last_frame = image
            events.add("mock_session_accepted")
            conn.sendall(create_ack(session_key, header))
            events.add("ack_sent")
            print("[MOCK V2] Ascon authentication OK; authenticated ACK")
        except (ValueError, ConnectionError, OSError) as exc:
            fallback = "malformed_frame" if isinstance(exc, ValueError) else "receiver_error"
            events.add(REJECTIONS.get(str(exc), fallback))
            print(f"[MOCK V2] NAK: {exc}")
            try:
                conn.sendall(b"NAK")
            except OSError:
                pass
            return

        with Session(session_key, challenge, seq, receiver=True) as session:
            del session_key
            session.confirm()
            if self.monitor:
                events.flush()
            self._serve_telemetry(conn, session, events)

    def _serve_telemetry(self, conn, session, events):
        def sample():
            reading = self.sensor.sample()
            events.add("telemetry_sampled")
            return reading

        try:
            for _ in range(MAX_SAMPLES):
                request = read_frame(conn, REQUEST_SIZE)
                if request is None:
                    return
                response = session.respond(request, sample)
                events.add("telemetry_encrypted")
                conn.sendall(response)
                events.add("telemetry_transmitted")
                if self.monitor:
                    events.flush()
        except TelemetryRejected as exc:
            events.add(exc.event_type)
        except OSError:
            # A legacy client may close immediately after receiving the STG2 ACK.
            if session.counter:
                events.add("telemetry_transport_error")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9000)
    args = p.parse_args()
    receiver = MockReceiver(monitor=True)
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((args.host, args.port))
        server.listen(2)
        print(f"[MOCK V2] Listening on {args.host}:{args.port}")
        while True:
            client, _ = server.accept()
            with client:
                receiver.serve_connection(client)


if __name__ == "__main__":
    main()
