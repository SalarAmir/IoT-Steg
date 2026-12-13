"""Hardware demo v2: challenge-bound Ascon key transfer with authenticated ACK.

Usage from project root:
  $env:IOT_STEG_HOST = "192.168.4.1"
  python -m gateway.demo_ascon --count 5
  python -m gateway.demo_ascon --count 0 --interval 600  # rotation (Ctrl+C to stop)
"""
import argparse
import ipaddress
import secrets
import socket
import struct
import time
from contextlib import contextmanager
from pathlib import Path

from dashboard.event_logger import EventBatch
from gateway.camera import capture_image
from gateway.metrics import PSNR_MIN, SSIM_MIN, calculate_metrics
from gateway.config import ESP32_IP, ESP32_PORT
from gateway.exchange_lock import exchange_lock
from gateway.protocol_v2 import (CHALLENGE_MAGIC, HEADER_SIZE, make_frame,
                                 next_counter, verify_ack)
from gateway.stego_v2 import embed, image_dimensions
from gateway.telemetry import Collection, READING_SIZE, Session, TelemetryRejected, read_frame

ROTATION_INTERVAL = 600


def recv_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            raise ConnectionError("Unexpected socket close")
        data.extend(part)
    return bytes(data)


@contextmanager
def observed_socket(connection, events):
    try:
        with connection as sock:
            yield sock
    finally:
        events.add("tcp_closed")


def receiver_source(host):
    if host == "localhost":
        return "mock"
    try:
        return "mock" if ipaddress.ip_address(host).is_loopback else "hardware"
    except ValueError:
        return "hardware"


def exchange(host=ESP32_IP, port=ESP32_PORT, *, image=None, frame_transform=None,
             source=None, monitor_db=None, telemetry=None):
    """One single handshake and key rotation. Return True only for authenticated ACK."""
    events = EventBatch(source or receiver_source(host), "gateway", monitor_db)
    if telemetry is not None and (events.source != "mock" or receiver_source(host) != "mock"):
        raise ValueError("Telemetry currently requires the local mock receiver.")
    if host == "localhost":
        events.endpoint = f"127.0.0.1:{port}"
    else:
        try:
            events.endpoint = f"{ipaddress.ip_address(host)}:{port}"
        except ValueError:
            pass
    with exchange_lock():
        try:
            return _exchange(host, port, image, frame_transform, events, telemetry)
        except Exception:
            events.add("rotation_failure")
            raise
        finally:
            events.flush()


def _exchange(host, port, image, frame_transform, events, telemetry):
    cover = capture_image() if image is None else image
    new_session = secrets.token_bytes(16)
    events.add("session_generated")
    # Create after challenge to bind this exact exchange and prevent replay.
    started = time.perf_counter()
    events.add("tcp_connecting")
    try:
        connection = socket.create_connection((host, port), timeout=10)
    except OSError:
        events.add("tcp_unavailable")
        raise
    with observed_socket(connection, events) as sock:
        events.add("tcp_connected")
        sock.settimeout(12)
        try:
            greeting = recv_exact(sock, 20)
        except (ConnectionError, TimeoutError):
            events.add("stg2_greeting_missing")
            raise
        if greeting[:4] != CHALLENGE_MAGIC:
            events.add("incompatible_receiver")
            raise ConnectionError("Receiver does not support STG2 challenge handshake")
        events.add("stg2_ready")
        challenge = greeting[4:]
        counter = next_counter()
        events.sequence = counter
        frame = make_frame(new_session, challenge, counter=counter)
        events.add("ascon_encrypted")
        if frame_transform is not None:
            frame = frame_transform(frame)
        embedding_started = time.perf_counter()
        stego = embed(cover, frame)
        embedding_ms = (time.perf_counter() - embedding_started) * 1000
        events.add("lsb_embedded", embedding_ms=embedding_ms)
        psnr, ssim = calculate_metrics(cover, stego)
        image_bytes = Path(stego).read_bytes()
        width, height = image_dimensions(image_bytes)
        quality_ok = psnr >= PSNR_MIN and ssim >= SSIM_MIN
        events.add(
            "quality_pass" if quality_ok else "quality_fail",
            psnr=float(psnr), ssim=float(ssim), image_bytes=len(image_bytes),
            width=width, height=height, frame_bytes=len(frame),
            capacity_bytes=width * height * 3 // 8,
        )
        if not quality_ok:
            raise RuntimeError("Image quality requirements not met")
        sock.sendall(struct.pack("!I", len(image_bytes)) + image_bytes)
        events.add("image_sent")
        try:
            response = recv_exact(sock, 3)
            tail = recv_exact(sock, 35) if response == b"ACK" else b""
        except TimeoutError:
            events.add("ack_timeout")
            raise
        if response == b"NAK":
            print("[ESP32] NAK (rejected)")
            events.add("nak")
            events.add("rotation_failure")
            return False
        if response != b"ACK":
            raise ConnectionError("Invalid receiver response")
        if not verify_ack(response + tail, new_session, frame[:HEADER_SIZE]):
            events.add("ack_invalid")
            raise RuntimeError("ACK authentication failed")
        events.add("ack_verified", exchange_ms=(time.perf_counter() - started) * 1000)
        events.add("rotation_success")
        print(f"[SUCCESS] Ascon session #{counter} installed; authenticated ACK")
        with Session(new_session, challenge, counter) as session:
            del new_session
            session.confirm()
            if telemetry is not None:
                _collect_telemetry(sock, session, telemetry, events)
        return True


def _collect_telemetry(sock, session, options, events):
    events.add("telemetry_started")
    events.flush()
    next_request_at = time.monotonic()
    try:
        for _ in range(options.samples):
            wait = next_request_at - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            sock.sendall(session.request())
            events.add("telemetry_requested")
            frame = read_frame(sock, READING_SIZE)
            if frame is None:
                raise ConnectionError("Receiver closed before sending telemetry.")
            reading = session.accept(frame)
            next_request_at = time.monotonic() + options.interval
            events.add("telemetry_authenticated")
            events.flush(reading=(
                events.endpoint, "EDGE-01", str(session.sequence), session.counter,
                session.established_at, reading.timestamp_ms, reading.temperature_centi,
                reading.humidity_centi, reading.voltage_mv, reading.uptime_seconds,
            ))
            print(f"[TELEMETRY] Simulated sample {session.counter}: "
                  f"{reading.temperature_centi / 100:.2f} C, "
                  f"{reading.humidity_centi / 100:.2f}% RH, {reading.voltage_mv / 1000:.3f} V")
    except TelemetryRejected as exc:
        events.add(exc.event_type)
        print(f"[TELEMETRY] Collection stopped ({exc.event_type})")
    except OSError:
        events.add("telemetry_transport_error")
        print("[TELEMETRY] Collection stopped (transport error)")
    finally:
        events.add("telemetry_closed")
        print(f"[TELEMETRY] Validated {session.counter}/{options.samples} requested samples")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=1, help="Number of exchanges; 0=run continuously")
    parser.add_argument("--interval", type=float, default=ROTATION_INTERVAL,
                        help="Seconds between exchanges; 600=10 minutes")
    parser.add_argument("--telemetry", action="store_true", help="Collect authenticated mock sensor readings")
    parser.add_argument("--samples", type=int, default=10, help="Telemetry samples per STG2 session")
    parser.add_argument("--telemetry-interval", type=float, default=2, help="Seconds between telemetry samples")
    args = parser.parse_args()
    if args.count < 0 or args.interval < 0:
        parser.error("count and interval must be nonnegative")
    telemetry = None
    if args.telemetry:
        if receiver_source(ESP32_IP) != "mock":
            parser.error("--telemetry requires the local mock receiver")
        try:
            telemetry = Collection(args.samples, args.telemetry_interval)
        except ValueError as exc:
            parser.error(str(exc))
    n = 0
    try:
        while args.count == 0 or n < args.count:
            n += 1
            start = time.monotonic()
            if not exchange(telemetry=telemetry):
                raise SystemExit("[FAILED] Receiver rejected exchange")
            if args.count == 0 or n < args.count:
                time.sleep(max(0, args.interval - (time.monotonic() - start)))
    except KeyboardInterrupt:
        print("\n[STOP] Key rotation terminated")


if __name__ == "__main__":
    main()
