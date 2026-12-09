from pathlib import Path


PAYLOAD_SIZE = 44


def embed_payload(image_path, payload):
    if len(payload) != PAYLOAD_SIZE:
        raise ValueError("Payload must be 44 bytes")

    image_data = bytearray(
        Path(image_path).read_bytes()
    )

    if image_data[:2] != b"BM":
        raise ValueError("Not a BMP image")

    pixel_offset = int.from_bytes(
        image_data[10:14], "little"
    )

    required_bits = len(payload) * 8

    if len(image_data) - pixel_offset < required_bits:
        raise ValueError("Image too small")

    bit_index = 0

    for byte in payload:
        for shift in range(7, -1, -1):

            bit = (byte >> shift) & 1

            position = pixel_offset + bit_index

            image_data[position] = (
                image_data[position] & 0xFE
            ) | bit

            bit_index += 1

    output = Path("data/stego_images/stego.bmp")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(image_data)

    print("[LSB] Encrypted payload hidden in image")
    print(f"[LSB] Stego image saved: {output}")

    return output


def extract_payload(image_path):
    image_data = Path(image_path).read_bytes()

    if len(image_data) < 54 or image_data[:2] != b"BM":
        raise ValueError("Invalid BMP image")

    pixel_offset = int.from_bytes(
        image_data[10:14], "little"
    )

    if pixel_offset + PAYLOAD_SIZE * 8 > len(image_data):
        raise ValueError("Incomplete BMP payload")

    payload = bytearray()

    for i in range(PAYLOAD_SIZE):

        byte = 0

        for j in range(8):
            position = pixel_offset + i * 8 + j

            bit = image_data[position] & 1

            byte = (byte << 1) | bit

        payload.append(byte)

    return bytes(payload)