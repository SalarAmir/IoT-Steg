# Team work split after security handover

| Area | Scope | Owner / status |
|---|---|---|
| Security protocol and crypto | NIST Ascon-AEAD128, authenticated ACK, challenge replay mitigation, NVS counter, lossless frame, gateway rotation loop | **Prepared as STG2 handover; awaiting physical ESP32 v2 check** |
| Camera capture | Replace generated BMP with OV2640 / Pi-camera real capture and conversion to lossless 24-bit RGB BMP | Assign to teammate |
| Raspberry Pi gateway | Deploy current Python gateway, network settings, keep time/counter state, package as service | Assign to teammate |
| Encrypted telemetry | Sender/receiver routines to encrypt actual sensor data under installed session key | Assign to teammate |
| Dashboard | FastAPI/Flask UI, data logging, key exchange events (never log live secret key) | Assign to teammate |
| Performance | Capture-to-delivery latency, device key extraction, RAM/Flash, PSNR, SSIM, BER, steganalysis tests | Assign to teammate |
| Power/hardware | LED state, batteries, regulated voltage, INA219 measurements, enclosures | Assign to teammate |
| Documentation | Update SDD, SRS divergence, protocols, performance and demo runbook | Joint ownership |

**Do not claim all SRS requirements are completed by the STG2 handover.**
