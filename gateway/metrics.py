import numpy as np
from PIL import Image

from skimage.metrics import (
    peak_signal_noise_ratio,
    structural_similarity
)

PSNR_MIN = 40
SSIM_MIN = 0.95


def calculate_metrics(original_path, stego_path, *, report=True):

    original = np.array(
        Image.open(original_path).convert("RGB")
    )

    stego = np.array(
        Image.open(stego_path).convert("RGB")
    )

    psnr = peak_signal_noise_ratio(
        original,
        stego,
        data_range=255
    )

    ssim = structural_similarity(
        original,
        stego,
        channel_axis=-1,
        data_range=255
    )

    if report:
        print(f"[METRICS] PSNR: {psnr:.2f} dB")
        print(f"[METRICS] SSIM: {ssim:.6f}")

    return psnr, ssim
