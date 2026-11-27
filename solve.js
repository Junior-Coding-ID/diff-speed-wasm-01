// diff-speed-wasm-01 — FINAL LOCK v3 ported to Rust/WASM + zero-copy JSON.
//
// The diff itself runs in WebAssembly (src/lib.rs, compiled to
// diff.wasm): the same Exact Forward Myers + Int32 Line-ID
// Canonicalization + Slab-Backed Packed Triangular Trace as the JS
// entry, with the same deletion-first tie-break and the same patch
// layout, so every answer is byte-identical to makefun-diff 1.0.0's.
// The cases file is parsed inside WASM, so the JS side never pays
// JSON.parse on the 8.5 MB input, and the line texts are never copied
// out of the input buffer.
//
// Written fresh for this entry. No code is copied from the reference
// program, jsdiff, or any public diff library. No dependencies.

import { readFileSync } from 'node:fs';

const wasmBytes = readFileSync(new URL('./diff.wasm', import.meta.url));
const { instance } = await WebAssembly.instantiate(wasmBytes);
const ex = instance.exports;
const memory = ex.memory;
const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

/** A fresh view of the module's memory (the buffer detaches on growth). */
function mem() {
  return new Uint8Array(memory.buffer);
}

function readU32(view, at) {
  return (view[at] | (view[at + 1] << 8) | (view[at + 2] << 16) | (view[at + 3] << 24)) >>> 0;
}

/** Copy bytes into WASM memory; returns the pointer. */
function copyIn(bytes) {
  const ptr = ex.alloc(bytes.length);
  mem().set(bytes, ptr);
  return ptr;
}

/**
 * Decode WASM output bytes to a JS string. When flags says the bytes
 * are pure ASCII, the native decoder is exact and fast. Otherwise the
 * manual WTF-8 decoder below runs, which maps lone-surrogate triples
 * (ED A0 80..ED BF BF) back to their lone-surrogate code units, so the
 * string is code-unit-identical to the oracle's.
 */
function decodeOut(ptr, len, flags) {
  const bytes = mem().slice(ptr, ptr + len);
  if ((flags & 1) === 0) return textDecoder.decode(bytes);
  return decodeWtf8(bytes);
}

/** Manual WTF-8 decoder: UTF-8 plus lone-surrogate triples. */
function decodeWtf8(bytes) {
  const units = [];
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i];
    if (b0 < 0x80) {
      units.push(b0);
      i += 1;
    } else if (b0 < 0xe0) {
      units.push(((b0 & 0x1f) << 6) | (bytes[i + 1] & 0x3f));
      i += 2;
    } else if (b0 === 0xed && i + 2 < bytes.length && (bytes[i + 1] & 0xf0) === 0xa0) {
      // Lone surrogate triple -> its code unit.
      units.push(0xd800 + ((bytes[i + 1] & 0x0f) << 6) + (bytes[i + 2] & 0x3f));
      i += 3;
    } else if (b0 < 0xf0) {
      units.push(((b0 & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f));
      i += 3;
    } else {
      const cp =
        ((b0 & 0x07) << 18) |
        ((bytes[i + 1] & 0x3f) << 12) |
        ((bytes[i + 2] & 0x3f) << 6) |
        (bytes[i + 3] & 0x3f);
      const v = cp - 0x10000;
      units.push(0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff));
      i += 4;
    }
  }
  // Join in chunks: fromCharCode on the whole array would overflow the stack.
  let s = '';
  for (let j = 0; j < units.length; j += 0x8000) {
    s += String.fromCharCode(...units.slice(j, j + 0x8000));
  }
  return s;
}

/**
 * Encode a JS string as WTF-8 bytes. ASCII strings take the native
 * encoder; anything else takes the manual loop (correctness path:
 * lone surrogates become their 3-byte WTF-8 form, so byte equality
 * stays code-unit equality).
 */
function encodeWtf8(str) {
  if (!/[^\x00-\x7F]/.test(str)) {
    const bytes = new Uint8Array(str.length);
    textEncoder.encodeInto(str, bytes);
    return bytes;
  }
  // Manual pass: measure, then fill.
  let len = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x80) len += 1;
    else if (c < 0x800) len += 2;
    else if (c >= 0xd800 && c < 0xdc00 && i + 1 < str.length) {
      const d = str.charCodeAt(i + 1);
      if (d >= 0xdc00 && d < 0xe000) {
        len += 4;
        i += 1;
      } else len += 3;
    } else len += 3;
  }
  const bytes = new Uint8Array(len);
  let j = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x80) {
      bytes[j++] = c;
    } else if (c < 0x800) {
      bytes[j++] = 0xc0 | (c >> 6);
      bytes[j++] = 0x80 | (c & 0x3f);
    } else if (c >= 0xd800 && c < 0xdc00 && i + 1 < str.length) {
      const d = str.charCodeAt(i + 1);
      if (d >= 0xdc00 && d < 0xe000) {
        const cp = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
        bytes[j++] = 0xf0 | (cp >> 18);
        bytes[j++] = 0x80 | ((cp >> 12) & 0x3f);
        bytes[j++] = 0x80 | ((cp >> 6) & 0x3f);
        bytes[j++] = 0x80 | (cp & 0x3f);
        i += 1;
      } else {
        bytes[j++] = 0xed;
        bytes[j++] = 0xa0 | ((c >> 6) & 0x0f);
        bytes[j++] = 0x80 | (c & 0x3f);
      }
    } else {
      bytes[j++] = 0xe0 | (c >> 12);
      bytes[j++] = 0x80 | ((c >> 6) & 0x3f);
      bytes[j++] = 0x80 | (c & 0x3f);
    }
  }
  return bytes;
}

/**
 * Call a WASM function whose results come back through out-parameter
 * cells (ptr, len, flags[, count]). Returns { text, count }.
 */
function callOut(fn, args, nOut) {
  // Always 16 bytes: the WASM side writes four out-cells (ptr, len,
  // flags, count) even when the caller only reads three.
  const outParams = ex.alloc(16);
  const rc = fn(...args, outParams, outParams + 4, outParams + 8, outParams + 12);
  if (rc !== 0) {
    ex.dealloc(outParams, 16);
    throw new Error('diff-speed-wasm: the WASM call failed');
  }
  const view = mem();
  const ptr = readU32(view, outParams);
  const len = readU32(view, outParams + 4);
  const flags = readU32(view, outParams + 8);
  const count = nOut > 3 ? readU32(view, outParams + 12) : 1;
  const text = decodeOut(ptr, len, flags);
  ex.free_output(ptr, len);
  ex.dealloc(outParams, 16);
  return { text, count };
}

/** makefun-diff 1.0.0's answer for one case's input: its own patch of { old, new }, as one JSON string. */
export function run(input) {
  if (input === null || typeof input !== 'object' || typeof input.old !== 'string' || typeof input.new !== 'string') {
    throw new TypeError('diff-speed-wasm: the input is { old, new }, two strings');
  }
  const oldBytes = encodeWtf8(input.old);
  const newBytes = encodeWtf8(input.new);
  const oldPtr = copyIn(oldBytes);
  const newPtr = copyIn(newBytes);
  try {
    return callOut(ex.solve_one, [oldPtr, oldBytes.length, newPtr, newBytes.length], 3).text;
  } finally {
    ex.dealloc(oldPtr, oldBytes.length);
    ex.dealloc(newPtr, newBytes.length);
  }
}

/**
 * Answer a whole cases file at once: the raw cases.json bytes in,
 * the answers.json bytes out (a JSON array of the patch strings, in
 * order). Returns { text, count } with count = the cases answered.
 * Throws when the file does not parse.
 */
export function solveAll(bytes) {
  const ptr = copyIn(bytes);
  try {
    return callOut(ex.solve_all, [ptr, bytes.length], 4);
  } finally {
    ex.dealloc(ptr, bytes.length);
  }
}
