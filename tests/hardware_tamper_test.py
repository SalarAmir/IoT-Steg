
from pathlib import Path

from gateway.camera import capture_image
from gateway.session_manager import generate_session_key
from gateway.crypto import encrypt_session_key
from gateway.steganography import embed_payload
from gateway.tcp_sender import send_image
from gateway.config import ESP32_IP, ESP32_PORT

print("\n=== HARDWARE TAMPERING TEST ===")

# Generate a fresh, valid encrypted session key
cover = capture_image()
session_key = generate_session_key()
encrypted = encrypt_session_key(session_key)
stego = embed_payload(cover, encrypted)

# Read the stego image without modifying the original
image = bytearray(Path(stego).read_bytes())

# Locate BMP pixel data
pixel_offset = int.from_bytes(image[10:14], "little")

# Flip one bit in the embedded AES-GCM ciphertext
# The first 12 bytes are the nonce
position = pixel_offset + (12 * 8)
assert position < len(image)

image[position] ^= 0x01

tampered = Path("data/stego_images/tampered.bmp")
tampered.write_bytes(image)

print("[ATTACK] One ciphertext bit modified")

# Send corrupted image to physical ESP32
accepted = send_image(tampered, ESP32_IP, ESP32_PORT)

if accepted:
    print("[FAIL] Tampered key was accepted!")
    raise SystemExit(1)
else:
    print("[PASS] Tampered key was rejected!")
