"""Gradually varying, explicitly simulated sensor values."""

import math
import time

from gateway.telemetry import SensorReading


class VirtualSensor:
    def __init__(self):
        self.started = time.monotonic()

    def sample(self):
        elapsed = time.monotonic() - self.started
        return SensorReading(
            round(2750 + 500 * math.sin(elapsed / 47)),
            round(5000 + 1500 * math.sin(elapsed / 83 + 0.6)),
            round(3150 + 115 * math.cos(elapsed / 137)),
            int(elapsed),
            time.time_ns() // 1_000_000,
        )
