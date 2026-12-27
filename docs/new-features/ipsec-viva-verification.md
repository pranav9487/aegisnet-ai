# Docker IPsec and rollback verification

Measured on 27 December 2026 at 06:06 UTC on `new-att` at `763ae47`. The test used the main Docker lab's `victim-client` (`172.28.0.10`) and `target-server` (`172.28.0.20`). The baseline GET returned HTTP 200 in 0.817 ms. Both peers started with empty IPv4 XFRM tables.

## Protected HTTP request

Temporary ESP transport policies covered TCP port 8080 between the two peers. The dashboard's **Check client request** returned **HTTP 200 in 1.21 ms** and reported that packet and byte counters increased in both directions. A separate invocation of the same collector on the live lab returned HTTP 200 in 1.133 ms and recorded these target-side counters.

| Direction | ESP packets before → after | ESP bytes before → after | SPI |
| --- | ---: | ---: | --- |
| Client → Server | 5 → 10 (+5) | 315 → 563 (+248) | `0x1b855c50` |
| Server → Client | 5 → 10 (+5) | 335 → 670 (+335) | `0x1949d0ef` |

The ESP counters include any traffic on the test associations during the observation interval.

## Controlled rollback

A synthetic 2,500 ms health reading triggered the existing verifier's 2,000 ms rollback threshold. The rollback removed the test policies and associations on both Docker peers. The timestamps below measure the real cleanup and HTTP requests.

| Measurement | Result |
| --- | ---: |
| Rollback start to completion of test entry removal | 417.685 ms |
| Rollback start to first dedicated post-rollback HTTP 200 | 565.593 ms |
| Removal completed to first dedicated post-rollback HTTP 200 | 147.908 ms |
| HTTP time measured by the dedicated post-rollback request | 1.105 ms |
| Benign HTTP probes before / during / after rollback | 5/5 · 4/4 · 13/13 |

The controller measured elapsed time for the dedicated check, including Docker command overhead. All 22 periodic probes returned HTTP 200 at a nominal 100 ms interval. No service interruption was observed at that sampling interval. The 565.593 ms value measures time to a verified response.

A separate post-test check confirmed zero IPv4 XFRM states and policies on both peers and another HTTP 200. The machine-readable result was saved locally in `logs/ipsec-viva-verification.json`.
