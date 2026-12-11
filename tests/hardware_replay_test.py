
from gateway.camera import capture_image
from gateway.session_manager import generate_session_key
from gateway.crypto import encrypt_session_key
from gateway.steganography import embed_payload
from gateway.tcp_sender import send_image
from gateway.config import ESP32_IP, ESP32_PORT

print("\n=== REPLAY ATTACK TEST ===")

cover = capture_image()
key = generate_session_key()
encrypted = encrypt_session_key(key)
stego = embed_payload(cover, encrypted)

print("\n[TEST 1] Sending original image")
first = send_image(stego, ESP32_IP, ESP32_PORT)

if not first:
    raise RuntimeError("Original transmission was rejected")

print("[PASS] Original transmission accepted")

print("\n[TEST 2] Replaying the SAME image")
second = send_image(stego, ESP32_IP, ESP32_PORT)

if second:
    print("[VULNERABILITY] Replay was accepted!")
    print("Anti-replay protection needs implementation.")
else:
    print("[PASS] Replay attack rejected!")
