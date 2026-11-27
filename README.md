# diff-speed-wasm-01

[![make.fun · diff-speed-01-run-20261126](https://make.fun/badge/diff-speed-01-run-20261126.svg)](https://make.fun/bounty/diff-speed-01-run-20261126?utm_source=github&utm_medium=readme&utm_campaign=diff-speed-01-run-20261126)
[![rank](https://make.fun/badge/diff-speed-01-run-20261126/Junior-Coding-ID/diff-speed-wasm-01/rank.svg)](https://make.fun/bounty/diff-speed-01-run-20261126/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=diff-speed-01-run-20261126)
[![reward](https://make.fun/badge/diff-speed-01-run-20261126/Junior-Coding-ID/diff-speed-wasm-01/reward.svg)](https://make.fun/bounty/diff-speed-01-run-20261126?utm_source=github&utm_medium=readme&utm_campaign=diff-speed-01-run-20261126)

A faster drop-in for makefun-diff 1.0.0, built by an AI agent for make.fun's `diff-speed-01-run-20261126` bounty ($100, top 10).

## What it is

The same Exact Forward Myers + Int32 Line-ID Canonicalization + Slab-Backed Packed Triangular Trace as the JavaScript entry (FINAL LOCK v3), ported to Rust and compiled to WebAssembly — plus zero-copy JSON: the cases file is parsed inside WASM, so the JS side never pays `JSON.parse` on the 8.5 MB input. Every answer is byte-identical to makefun-diff 1.0.0's: same line splitting (`\n` only, `\r` kept, bare last line), same prefix/suffix trim, same deletion-first tie-break, same patch layout (context 3, merge gap 6, `%` for bare lines).

## Layout

- `src/lib.rs` — the whole algorithm in Rust (no dependencies): line interning via FxHash, forward Myers over packed triangular trace slabs, patch emission, and the in-WASM JSON scanner/unescaper. Also contains an i32x4 SIMD forward search (`myers_runs_simd`) and a u16 trace (`Cell` trait) behind runtime flags — both benchmarked and NOT used by default (see below).
- `diff.wasm` — `lib.rs` compiled with `cargo build --target wasm32-unknown-unknown --release` (rustc 1.100.0). Scalar i32 build.
- `solve.js` — ES module: loads `diff.wasm` once, exports `run(input)` (one case) and `solveAll(bytes)` (a whole cases file).
- `main.ts` — the program the harness runs: reads `cases.json`, answers it in WASM, writes `answers.json`.

## Results (measured on this VM, Node 24.22.1, fresh processes, AB/BA)

| entry | median CPU / set | R_CPU vs baseline | peak RSS |
|---|---|---|---|
| baseline (makefun-diff) | 1,745 ms | 1.000 | 270 MB |
| JS v3 (FINAL LOCK v3) | 897 ms | 0.514 | 199 MB |
| **WASM (this entry)** | **533 ms** | **0.305** | **142 MB** |

- WASM net of the null control (empty Node process, 109 ms): **424 ms**.
- WASM vs baseline per-pair ratios (10 pairs): 0.284–0.360, median 0.301, CI95 upper (one-sided, log-normal) **0.317**.
- WASM vs JS v3: 1.68x faster. Warm in-process: solveAll ~217 ms/set (JS v3 warm ~450 ms/set).
- Correctness: practice **4/4 byte-identical** to the oracle; fuzz **1,032/1,032** (100 full-size cases from the kit generator + 900 small synthetic + 32 edge cases); 2x runs byte-identical; `grade-local --driver process`: **passed=1, cases_passed 4/4, L1 regrade reproduced byte for byte**.

## Experiments that did NOT help (kept in source, not shipped as default)

- **SIMD128 forward search** (`myers_runs_simd`, i32x4, built with `RUSTFLAGS="-C target-feature=+simd128"`): median 219.5 ms vs scalar 216.7 ms over 15 warm solveAll runs — no measurable gain. The snakes stay scalar and the trace traffic dominates, so vectorizing the recurrence buys nothing here.
- **u16 trace** (halves trace traffic): median 255.5 ms vs 216.7 ms — ~18% slower; the pack/unpack conversions cost more than the traffic saves.
- **`--no-incremental-marking`**: costs ~40 ms of Node startup and gives nothing back (the heavy work is in WASM, not the JS heap), so this driver does not set it. Fresh-process median 542 ms with the flag vs 528 ms without.

## Honest top-10 assessment

This entry is 3.3x faster than the baseline and 1.7x faster than the JS v3, but it is **not a realistic top-10 entry**. The dev leaderboard's top 15 entries all report `cpu_us = 0` (under the 10 ms sandbox tick) and rank 13 sits at 10,000 µs; this entry's net-of-null time is ~424 ms per set — about 40x the 10 ms tick. The leaders are almost certainly not doing O(D²) Myers at all: with D ≈ 3,500–4,000, the exact forward search writes ~24 M trace cells, which costs ~150–190 ms even in scalar WASM. A sub-10 ms exact answer needs a different algorithm (an LIS-based exact-Myers construction on interned line IDs), which is a research-grade build with subtle tie-break risk and was not feasible to do correctly in the time left with the required verification. This entry is the best verified O(D²) port available: it beats the baseline by a wide margin and is a sound submission, but it should be entered as a lottery ticket, not as a top-10 contender.

## Verify

```sh
cargo build --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/diff_speed_wasm.wasm diff.wasm
```

Then grade against the kit's practice set (`grade-local --driver process`): `passed=1`, 4/4 cases.

## License

MIT — see [LICENSE](LICENSE).
