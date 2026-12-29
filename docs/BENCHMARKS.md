# Khaquon Benchmarks (Local Measured)

- **Date:** 2026-12-21
- **Hardware:** `11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz` (8 logical CPUs)
- **OS / Arch:** Windows (`x86_64`), release profile (`cargo build --release -p caplane-bench`)
- **Command:** `target\release\caplane-bench.exe 5000`
- **Workload:** JSON-RPC `tools/call` (`db.query` with `SqlGuard { read_only: true, max_rows: 100 }`), strict JSON canonicalization, tool-schema SHA-256 pin verify, rate/budget/loop controls, `Gate` evaluation, Ed25519 `ReceiptV2` signing & chaining, SIEM/OTel record emission, and mock upstream.

## Verified Results (`n = 5,000` per mode)

| Mode | p50 (µs) | p95 (µs) | p99 (µs) | Throughput (req/s) | Total (ms) |
|---|---:|---:|---:|---:|---:|
| In-process pipeline (`v0.2.1`) | 55 | 102 | 161 | 14,945 | 335 |
| Loopback HTTP/1.1 round-trip (`v0.2.1`, fresh TCP connect per request) | 274 | 399 | 530 | 3,060 | 1,634 |

## Caveats (Honest Measurement Scope)
- Single-node, single-client sequential loopback benchmark against an in-memory mock upstream; does **not** include real DB/network latency, TLS handshakes, disk `fsync` per receipt, or high-concurrency contention.
- Policy check + Ed25519 `ReceiptV2` signing target (`< 2 ms` p95) is met locally (`0.102 ms` in-process, `0.399 ms` loopback HTTP/1.1 round-trip).

## v0.2.2 source, 29 December 2026 (not released)

`caplane-bench 2000`, Windows x86_64, three runs. Includes the definition check before each call, with the tool list answered in process; a real upstream adds its own time.

| Run | In-process p50 / p95 | Loopback HTTP p50 / p95 / p99 |
|---|---|---|
| 1 | 0.107 / 0.230 ms | 0.489 / 1.075 / 1.546 ms |
| 2 | 0.123 / 0.310 ms | 0.455 / 0.990 / 1.465 ms |
| 3 | 0.152 / 0.262 ms | 0.611 / 1.395 / 1.812 ms |
