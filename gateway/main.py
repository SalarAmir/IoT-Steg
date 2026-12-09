from gateway.camera import capture_image
from gateway.session_manager import generate_session_key
from gateway.crypto import (
    encrypt_session_key,
    decrypt_session_key
)
from gateway.steganography import (
    embed_payload,
    extract_payload
)
from gateway.metrics import calculate_metrics
from gateway.tcp_sender import send_image
from gateway.config import ESP32_IP, ESP32_PORT


def main():

    print("\n============================")
    print("     IoT-Steg Gateway")
    print("============================\n")

    # Step 1: Generate image
    cover_image = capture_image()

    # Step 2: Generate session key
    session_key = generate_session_key()

    # Step 3: Encrypt key
    encrypted_payload = encrypt_session_key(
        session_key
    )

    # Step 4: Hide encrypted key in image
    stego_image = embed_payload(
        cover_image,
        encrypted_payload
    )

    # Step 5: Calculate image quality
    psnr, ssim = calculate_metrics(
        cover_image,
        stego_image
    )

    if psnr < 40 or ssim < 0.95:
        raise RuntimeError("Image quality check failed")

    # Step 6: Local verification before sending
    extracted_payload = extract_payload(stego_image)

    recovered_key = decrypt_session_key(
        extracted_payload
    )

    if recovered_key != session_key:
        raise RuntimeError("Local verification failed")

    print("[TEST] Local encryption and LSB test PASSED")

    # Step 7: Send image to receiver
    success = send_image(
        stego_image,
        ESP32_IP,
        ESP32_PORT
    )

    # Step 8: Check acknowledgment
    if success:
        print("\n[SUCCESS] Receiver returned ACK")
    else:
        print("\n[FAILED] Receiver rejected image")


if __name__ == "__main__":
    main()