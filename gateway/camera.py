from pathlib import Path
from PIL import Image


def capture_image():
    """Generate a sample image instead of using a camera."""

    output = Path("data/cover_images/cover.bmp")
    output.parent.mkdir(parents=True, exist_ok=True)

    image = Image.new("RGB", (64, 64))

    for y in range(64):
        for x in range(64):
            image.putpixel(
                (x, y),
                (x * 4, y * 4, 150)
            )

    image.save(output)

    print(f"[CAMERA] Image saved: {output}")

    return output


if __name__ == "__main__":
    capture_image()