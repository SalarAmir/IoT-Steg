"""Demo-readiness regression tests for the 2026-12-09 IoT-Steg Python prototype.
Run from repository root: python -m pytest -q tests/test_demo_readiness.py
The replay test is xfail because replay protection is not implemented.
"""
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from gateway.camera import capture_image
from gateway.crypto import encrypt_session_key, decrypt_session_key
from gateway.metrics import calculate_metrics
from gateway.session_manager import generate_session_key
from gateway.steganography import embed_payload, extract_payload
from gateway.tcp_sender import send_image


@pytest.fixture
def valid_files():
    cover = capture_image()
    key = generate_session_key()
    encrypted = encrypt_session_key(key)
    stego = embed_payload(cover, encrypted)
    return cover, stego, key, encrypted


def test_generated_image_size(valid_files):
    cover, _, _, _ = valid_files
    data = cover.read_bytes()
    assert data.startswith(b"BM")
    assert len(data) == 12342, "ESP32 firmware hardcodes IMAGE_SIZE=12342"


def test_key_is_random_and_128_bits():
    a, b = generate_session_key(), generate_session_key()
    assert len(a) == len(b) == 16
    assert a != b


def test_aes_gcm_encrypt_decrypt_and_tamper():
    key = generate_session_key()
    payload = encrypt_session_key(key)
    assert len(payload) == 44
    assert decrypt_session_key(payload) == key
    modified = bytearray(payload)
    modified[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        decrypt_session_key(bytes(modified))


def test_lsb_roundtrip_metrics(valid_files):
    cover, stego, key, encrypted = valid_files
    assert extract_payload(stego) == encrypted
    assert decrypt_session_key(extract_payload(stego)) == key
    psnr, ssim = calculate_metrics(cover, stego)
    assert psnr >= 40
    assert ssim >= 0.95


def test_invalid_payload_size_rejected():
    with pytest.raises(ValueError):
        decrypt_session_key(b"bad")
    with pytest.raises(ValueError):
        embed_payload(capture_image(), b"bad")


def test_tampered_stego_rejected(valid_files, tmp_path):
    _, stego, _, _ = valid_files
    data = bytearray(stego.read_bytes())
    offset = int.from_bytes(data[10:14], "little")
    data[offset + 8] ^= 1
    damaged = tmp_path / "tampered.bmp"
    damaged.write_bytes(data)
    with pytest.raises(InvalidTag):
        decrypt_session_key(extract_payload(damaged))


@pytest.fixture(scope="module")
def mock_server():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        address = reservation.getsockname()
    # Keep the legacy fixture independent of an active STG2 demo on port 9000.
    code = "import sys; from simulation import mock_esp32; mock_esp32.PORT = int(sys.argv[1]); mock_esp32.main()"
    proc = subprocess.Popen(
        [sys.executable, "-c", code, str(address[1])],
        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
    )
    try:
        for _ in range(50):
            if proc.poll() is not None:
                raise RuntimeError("Mock receiver terminated")
            try:
                with socket.create_connection(address, timeout=0.1):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Mock receiver did not start")
        yield address
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def send_bytes(data, address):
    with socket.create_connection(address, timeout=2) as sock:
        sock.settimeout(3)
        sock.sendall(struct.pack("!I", len(data)))
        sock.sendall(data)
        return sock.recv(3)


def test_mock_receiver_ack(valid_files, mock_server):
    _, stego, _, _ = valid_files
    assert send_image(stego, *mock_server) is True


def test_mock_receiver_nak_on_tamper(valid_files, mock_server):
    _, stego, _, _ = valid_files
    data = bytearray(stego.read_bytes())
    offset = int.from_bytes(data[10:14], "little")
    data[offset + 8] ^= 1
    assert send_bytes(data, mock_server) == b"NAK"


def test_mock_receiver_nak_on_invalid_file(mock_server):
    assert send_bytes(b"not a bmp" * 20, mock_server) == b"NAK"


@pytest.mark.xfail(reason="Replay/nonce cache and timestamp checking not implemented", strict=True)
def test_replay_of_same_stego_must_be_rejected(valid_files, mock_server):
    _, stego, _, _ = valid_files
    data = stego.read_bytes()
    assert send_bytes(data, mock_server) == b"ACK"
    assert send_bytes(data, mock_server) == b"NAK", "Same valid key image was accepted twice"
