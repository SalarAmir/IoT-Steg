"""BMP pixel-only LSB embedding for variable-size STG2 frames.

Supports uncompressed 24-bit BMP only; avoids mutating headers and row padding.
"""
from pathlib import Path
from gateway.protocol_v2 import FRAME_SIZE


def _image_layout(data: bytes):
    if len(data) < 54 or data[:2] != b"BM":
        raise ValueError("Not a BMP")
    offset = int.from_bytes(data[10:14], "little")
    dib_size = int.from_bytes(data[14:18], "little")
    width = int.from_bytes(data[18:22], "little", signed=True)
    height = int.from_bytes(data[22:26], "little", signed=True)
    planes = int.from_bytes(data[26:28], "little")
    bpp = int.from_bytes(data[28:30], "little")
    compression = int.from_bytes(data[30:34], "little")
    if dib_size < 40 or width <= 0 or height == 0 or planes != 1 or bpp != 24 or compression != 0:
        raise ValueError("Requires uncompressed 24-bit BMP")
    stride = ((width * 3 + 3) // 4) * 4
    if offset < 54 or offset + abs(height) * stride > len(data):
        raise ValueError("Truncated bitmap")
    return offset, width * 3, abs(height), stride


def _positions(data):
    offset, rowbytes, rows, stride = _image_layout(data)
    for row in range(rows):
        for col in range(rowbytes):
            yield offset + row * stride + col


def image_dimensions(data):
    _, rowbytes, rows, _ = _image_layout(data)
    return rowbytes // 3, rows


def embed(image_path, payload: bytes, output="data/stego_images/stego_v2.bmp"):
    if len(payload) != FRAME_SIZE:
        raise ValueError("Wrong protocol frame size")
    data = bytearray(Path(image_path).read_bytes())
    offset, rowbytes, rows, _ = _image_layout(data)
    if len(payload) * 8 > rowbytes * rows:
        raise ValueError("Image has insufficient capacity")
    indexes = iter(_positions(data))
    for byte in payload:
        for shift in range(7, -1, -1):
            i = next(indexes)
            data[i] = (data[i] & 0xFE) | ((byte >> shift) & 1)
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    return out


def extract_bytes(image_bytes: bytes) -> bytes:
    positions = iter(_positions(image_bytes))
    output = bytearray()
    for _ in range(FRAME_SIZE):
        b = 0
        for _ in range(8):
            try:
                b = (b << 1) | (image_bytes[next(positions)] & 1)
            except StopIteration:
                raise ValueError("Insufficient carrier capacity") from None
        output.append(b)
    return bytes(output)
