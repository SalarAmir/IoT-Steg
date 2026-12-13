# TEL2 encrypted sensor telemetry

TEL2 is an optional extension on the same TCP connection as an STG2 exchange.
It is implemented for the Python mock receiver. Physical ESP32 telemetry is
pending implementation and verification.

## Connection and session

1. Complete the existing STG2 challenge, stego image, and ACK exchange.
   The gateway starts TEL2 only after verifying the authenticated ACK.
   The receiver enables TEL2 only after validating the STG2 frame and
   sending its authenticated ACK.
2. The gateway sends one authenticated request. The receiver replies with
   one encrypted reading bearing the same counter. There is at most one
   outstanding request. The first request uses counter 1 and each successfully
   validated response advances the counter for the next request.
3. Counters, the 128-bit session key, derived keys, and the most recent validated
   reading are held in process memory for the connection. Closing the socket
   ends the session and releases application references to the keys. Python
   cannot guarantee erasure of immutable byte strings. The mock retains its
   existing STG2 high-water counter across connections in the same process.
4. A new STG2 exchange establishes a fresh session and resets its telemetry
   counter to 1 for the first reading. A frame declaring the previous session
   sequence is rejected. Frames that claim the current sequence still need
   a valid tag under the current derived key.

Legacy clients can close immediately after receiving the existing ACK. The mock
allows up to 12 seconds for the next complete TEL2 frame and serves at most
60 requests per connection. The gateway closes the connection if telemetry
fails. TEL2 failure is separate from the outcome of an already verified STG2 ACK.

## Key derivation and nonce

Use HKDF-SHA256 as defined in RFC 5869 with the 16-byte STG2 session key as IKM,
the original 16-byte STG2 challenge as salt, and output length 16 bytes.
Use these case-sensitive ASCII info strings with no trailing NUL.

| Direction | HKDF info |
|---|---|
| Gateway to receiver | `IoT-Steg/STG2/TEL2/request` |
| Receiver to gateway | `IoT-Steg/STG2/TEL2/reading` |

For either direction, the 128-bit Ascon nonce is the concatenation of the
big-endian 64-bit STG2 sequence and the big-endian 64-bit telemetry counter.
Requests and readings use different keys, and each direction encrypts once
per counter. The ACK continues to use the original STG2 session key.

## Fixed-length binary frames

All multibyte fields are big-endian. The header is 25 bytes and is passed as
associated data exactly as received. It remains visible on the wire.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 4 | ASCII `TEL2` |
| 4 | 1 | Type, 1 for request or 2 for reading |
| 5 | 2 | Unsigned sender ID, gateway 1 or receiver 2 |
| 7 | 2 | Unsigned recipient ID, receiver 2 or gateway 1 |
| 9 | 8 | Unsigned STG2 session sequence |
| 17 | 8 | Unsigned telemetry counter |
| 25 | 0 or 22 | Ascon ciphertext, empty for a request or 22 bytes for a reading |
| 25 or 47 | 16 | Ascon authentication tag |

The request is exactly 41 bytes and the reading exactly 63 bytes. Neither has a
separate length prefix. The connection state determines the expected frame
type and length. Request tag authentication covers an empty plaintext.
A reading decrypts to the following 22-byte payload.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 2 | Signed temperature in hundredths of °C, −4000 to 12500 |
| 2 | 2 | Unsigned relative humidity in hundredths of a percent, 0 to 10000 |
| 4 | 2 | Unsigned battery voltage in millivolts, 0 to 6000 |
| 6 | 8 | Unsigned uptime in whole seconds, less than 2⁵³ |
| 14 | 8 | Unsigned Unix timestamp in milliseconds, 1 to 253402300799999 |

The caller rejects invalid lengths, identifiers, session sequences and tags.
After authenticating a frame, it rejects repeated or skipped counters. On the
gateway, sensor field validation happens before advancing the counter or
publishing any values. The timestamp is authenticated sender data. Freshness
for this extension depends on connection and counter state, with no absolute
clock-skew check. A rejected or truncated response ends collection.

## Dashboard records

SQLite stores authenticated sensor values, counters, timestamps, and sanitized
event metadata. It stores no keys, ciphertext, or raw frames. Accepted and
rejected counts are gateway observations for the selected mock endpoint.
An EOF or timeout at a frame boundary is a transport failure and does not
count as a rejected reading. The page shows the current session while
collection is active and keeps the last reading's session sequence after closure.
For a gateway process that stops without closing cleanly, the active indicator
expires after 25 seconds without accepted data. Sensor values are simulated
at the receiver and travel through the same authenticated TCP path as real
measurements would.

## ESP-IDF migration for ESP32-WROOM-32D

1. In `esp32/main/main.c`, retain the accepted session sequence, key, and
   STG2 challenge in per-connection state through `process_frame()` and the
   ACK send. Change the connection handler to enter the optional TEL2 request
   loop only after the existing authenticated ACK has been sent.
2. Derive both 16-byte keys using HKDF-SHA256 with the exact salt, IKM, and
   info strings above. Use the existing ESP-IDF Ascon implementation for tag
   verification on requests and encryption of readings. Use the same
   big-endian encoding and nonce construction.
3. Read exactly 41 bytes under a bounded deadline, treating EOF between
   requests as a normal close. Validate the header, tag, and next counter before
   sampling. Encode the 22-byte payload using calibrated sensor readings,
   monotonic device uptime, and a valid UTC time source. Return the 63-byte
   reading, then advance the per-session counter. Release connection state
   and clear key buffers on exit.
4. Validate the port with deterministic cross-language wire fixtures and
   run the existing STG2 tests plus TEL2 loopback and hardware tests. Check
   memory use, TCP deadlines, timestamp behavior, and recovery after Wi-Fi
   disconnect before enabling the dashboard's physical telemetry controls.

This extension uses the demo STG2 trust model, including its public demo KEK.
Connection loss requires a new STG2 exchange. ACK-loss recovery and
production-grade rotation remain outside the scope of the demo.
