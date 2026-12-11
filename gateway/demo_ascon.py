"""Hardware demo v2: challenge-bound Ascon key transfer with authenticated ACK.

Usage from project root:
  $env:IOT_STEG_HOST = "192.168.4.1"
  python -m gateway.demo_ascon --count 5
  python -m gateway.demo_ascon --count 0 --interval 600  # rotation (Ctrl+C to stop)
"""
import argparse
import secrets
import socket
import struct
import time
from gateway.camera import capture_image
from gateway.metrics import calculate_metrics
from gateway.config import ESP32_IP, ESP32_PORT
from gateway.protocol_v2 import (CHALLENGE_MAGIC, HEADER_SIZE, make_frame,
                                 next_counter, verify_ack)
from gateway.stego_v2 import embed


def recv_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            raise ConnectionError("Unexpected socket close")
        data.extend(part)
    return bytes(data)


def exchange(host=ESP32_IP, port=ESP32_PORT, *, image=None, frame_transform=None):
    """One single handshake and key rotation. Return True only for authenticated ACK."""
    cover = capture_image() if image is None else image
    new_session = secrets.token_bytes(16)
    # Create after challenge to bind this exact exchange and prevent replay.
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.settimeout(12)
        greeting = recv_exact(sock, 20)
        if greeting[:4] != CHALLENGE_MAGIC:
            raise ConnectionError("Receiver does not support STG2 challenge handshake")
        challenge = greeting[4:]
        counter = next_counter()
        frame = make_frame(new_session, challenge, counter=counter)
        if frame_transform is not None:
            frame = frame_transform(frame)
        stego = embed(cover, frame)
        psnr, ssim = calculate_metrics(cover, stego)
        if psnr < 40 or ssim < 0.95:
            raise RuntimeError("Image quality requirements not met")
        image_bytes = stego.read_bytes()
        sock.sendall(struct.pack("!I", len(image_bytes)) + image_bytes)
        response = recv_exact(sock, 3)
        if response == b"NAK":
            print("[ESP32] NAK (rejected)")
            return False
        if response != b"ACK":
            raise ConnectionError(f"Invalid receiver response: {response!r}")
        tail = recv_exact(sock, 35)  # 16 nonce + 3 ciphertext + 16 tag
        if not verify_ack(response + tail, new_session, frame[:HEADER_SIZE]):
            raise RuntimeError("ACK authentication failed")
        print(f"[SUCCESS] Ascon session #{counter} installed; authenticated ACK")
        return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=1, help="Number of exchanges; 0=run continuously")
    parser.add_argument("--interval", type=float, default=600, help="Seconds between exchanges; 600=10 minutes")
    args = parser.parse_args()
    if args.count < 0 or args.interval < 0:
        parser.error("count and interval must be nonnegative")
    n = 0
    try:
        while args.count == 0 or n < args.count:
            n += 1
            start = time.monotonic()
            if not exchange():
                raise SystemExit("[FAILED] Receiver rejected exchange")
            if args.count == 0 or n < args.count:
                time.sleep(max(0, args.interval - (time.monotonic() - start)))
    except KeyboardInterrupt:
        print("\n[STOP] Key rotation terminated")


if __name__ == "__main__":
    main()
