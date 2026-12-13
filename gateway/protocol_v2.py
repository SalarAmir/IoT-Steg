"""IoT-Steg v2 wire format. Big-endian metadata; NIST Ascon-AEAD128 payload.

This is a demo protocol, not a standardized production key-establishment protocol.
The gateway and ESP32 have a pre-provisioned KEK, never transmit it on the wire.
"""
import os
import secrets
import struct
import time
from pathlib import Path

from gateway.ascon_aead128 import encrypt, decrypt

# PUBLIC DEMONSTRATION KEY ONLY; replace with unique, securely provisioned KEK.
DEMO_KEK = bytes.fromhex("00112233445566778899aabbccddeeff")
MAGIC = b"STG2"
CHALLENGE_MAGIC = b"CHL2"
HEADER = struct.Struct(">4sHHHQQ16s16s")
HEADER_SIZE = HEADER.size  # 58
FRAME_SIZE = HEADER_SIZE + 16 + 16  # ciphertext||tag = 32; total 90 bytes
SENDER_ID = 1
RECEIVER_ID = 2
ACK_AD_SUFFIX = b"ACK2"
COUNTER_FILE = Path("data/protocol_v2_counter.txt")


def next_counter(path=COUNTER_FILE):
    """Monotonic counter across gateway process restarts (single sender only)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    previous = int(path.read_text().strip()) if path.exists() else 0
    counter = max(previous + 1, time.time_ns())
    if counter >= 1 << 64:
        raise OverflowError("Counter exhausted")
    temp = path.with_suffix(".tmp")
    temp.write_text(str(counter))
    os.replace(temp, path)
    return counter


def make_frame(session_key: bytes, challenge: bytes, *, counter: int, timestamp: int | None = None,
               nonce: bytes | None = None, kek: bytes = DEMO_KEK) -> bytes:
    if len(session_key) != 16 or len(challenge) != 16 or len(kek) != 16:
        raise ValueError("Invalid key/challenge length")
    if not 0 < counter < 1 << 64:
        raise ValueError("Invalid sequence counter")
    timestamp = int(time.time()) if timestamp is None else timestamp
    nonce = secrets.token_bytes(16) if nonce is None else nonce
    if len(nonce) != 16:
        raise ValueError("NIST Ascon requires a 16-byte nonce")
    header = HEADER.pack(MAGIC, FRAME_SIZE, SENDER_ID, RECEIVER_ID,
                         counter, timestamp, challenge, nonce)
    return header + encrypt(kek, nonce, header, session_key)


def verify_frame(frame: bytes, challenge: bytes, *, last_counter=0,
                 kek: bytes = DEMO_KEK, timings=None) -> tuple[bytes, int, bytes]:
    """For mock receiver/tests only; physical receiver uses C validator."""
    if len(frame) != FRAME_SIZE:
        raise ValueError("Wrong frame size")
    magic, declared, sid, rid, seq, ts, received_challenge, nonce = HEADER.unpack(frame[:HEADER_SIZE])
    if magic != MAGIC or declared != FRAME_SIZE or sid != SENDER_ID or rid != RECEIVER_ID:
        raise ValueError("Wrong header")
    if received_challenge != challenge:
        raise ValueError("Replay challenge mismatch")
    if seq <= last_counter:
        raise ValueError("Replay sequence counter")
    # timestamp is authenticated and logged; ESP has no trusted UTC clock on AP-only mode.
    started = time.perf_counter() if timings is not None else None
    session_key = decrypt(kek, nonce, frame[:HEADER_SIZE], frame[HEADER_SIZE:])
    if timings is not None:
        timings["decryption_ms"] = (time.perf_counter() - started) * 1000
    if len(session_key) != 16:
        raise ValueError("Wrong session key length")
    return session_key, seq, frame[:HEADER_SIZE]


def create_ack(session_key: bytes, header: bytes, *, nonce: bytes | None = None) -> bytes:
    nonce = secrets.token_bytes(16) if nonce is None else nonce
    return b"ACK" + nonce + encrypt(session_key, nonce, header + ACK_AD_SUFFIX, b"ACK")


def verify_ack(reply: bytes, session_key: bytes, header: bytes) -> bool:
    if len(reply) != 3 + 16 + 3 + 16 or not reply.startswith(b"ACK"):
        return False
    try:
        return decrypt(session_key, reply[3:19], header + ACK_AD_SUFFIX, reply[19:]) == b"ACK"
    except ValueError:
        return False
