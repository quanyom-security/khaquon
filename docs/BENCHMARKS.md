# Khaquon Benchmarks (Local Measured)

- **Date:** 2026-12-21
- **Hardware:** `11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz` (8 logical CPUs)
- **OS / Arch:** Windows (`x86_64`), release profile (`cargo build --release -p caplane-bench`)
- **Command:** `target\release\caplane-bench.exe 5000`
- **Workload:** JSON-RPC `tools/call` (`db.query` with `SqlGuard { read_only: true, max_rows: 100 }`), strict JSON canonicalization, tool-schema SHA-256 pin verify, rate/budget/loop controls, `Gate` evaluation, Ed25519 `ReceiptV2` signing & chaining, SIEM/OTel record emission, and mock upstream.

## Verified Results (`n = 5,000` per mode)

| Mode | p50 (µs) | p95 (µs) | p99 (µs) | Throughput (req/s) | Total (ms) |
|---|---:|---:|---:|---:|---:|
| In-process pipeline | 51 | 126 | 224 | 14,097 | 355 |
| Loopback HTTP/1.1 round-trip (fresh TCP connect per request) | 261 | 403 | 581 | 3,108 | 1,609 |

## Caveats (Honest Measurement Scope)
- Single-node, single-client sequential loopback benchmark against an in-memory mock upstream; does **not** include real DB/network latency, TLS handshakes, disk `fsync` per receipt, or high-concurrency contention.
- Policy check + Ed25519 `ReceiptV2` signing target (`< 2 ms` p95) is met locally (`0.126 ms` in-process, `0.403 ms` loopback HTTP/1.1 round-trip).
