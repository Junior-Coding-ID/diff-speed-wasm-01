// diff-speed-wasm-01 — entry driver (Node 22, standard library only).
// The harness runs `node /bot/main.ts`. It reads /input/cases.json as
// raw bytes and answers the whole set inside WebAssembly (solveAll in
// solve.js): the cases file is parsed there, each case is diffed alone
// with run()'s exact algorithm, and the answers.json bytes come back
// to be written to /output/answers.json. Outside a container
// MAKEFUN_INPUT_DIR and MAKEFUN_OUTPUT_DIR stand in for /input and
// /output.
//
// If the in-WASM parse ever fails, the driver falls back to the
// per-case path: JSON.parse in JS, then run() per case, then
// JSON.stringify — the same answers, just slower.

import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

// NOTE: unlike the JS v3 build, this driver does NOT set
// --no-incremental-marking. Measured on this VM the flag costs ~40 ms
// of Node startup (empty-process CPU 0.156 s with it vs 0.115 s without)
// and gives nothing back: the heavy work runs inside WASM, not in the
// JS heap, so the GC mode does not touch it. Fresh-process median CPU
// with the flag 542 ms vs 528 ms without it (6 runs each).

/** solve.js, imported by its URL (a .js module carries no types) and typed by its contract. */
const { run, solveAll } = (await import(new URL('./solve.js', import.meta.url).href)) as {
  run: (input: unknown) => string;
  solveAll: (bytes: Uint8Array) => { text: string; count: number };
};

const INPUT_DIR = process.env.MAKEFUN_INPUT_DIR ?? '/input';
const OUTPUT_DIR = process.env.MAKEFUN_OUTPUT_DIR ?? '/output';

const raw = readFileSync(join(INPUT_DIR, 'cases.json'));
let answersText: string;
let count = 0;
try {
  const solved = solveAll(raw);
  answersText = solved.text;
  count = solved.count;
} catch {
  // Fallback: per-case through run().
  const cases = JSON.parse(raw.toString('utf8')) as { id: string; input: unknown }[];
  const answers = cases.map((c) => run(c.input));
  answersText = JSON.stringify(answers);
  count = cases.length;
}
writeFileSync(join(OUTPUT_DIR, 'answers.json'), answersText);

// Self-check: report how many answers actually landed, so a silent empty
// run is visible in the log instead of passing quietly.
console.log(`diff-speed: ${count} answers written`);
