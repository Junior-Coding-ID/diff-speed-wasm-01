//! diff-speed-wasm — Exact Forward Myers + Int32 Line-ID Canonicalization
//! + Slab-Backed Packed Triangular Trace, compiled to WebAssembly.
//!
//! A faster drop-in for makefun-diff 1.0.0. Written fresh for this entry
//! in this session. The algorithm is the FINAL LOCK v3 design: the same
//! line splitting, the same common prefix/suffix trim, the same greedy
//! Myers search with the deletion-first tie-break, the same patch layout
//! (context 3, merge gap 6, '%' for bare lines). Every answer is
//! byte-identical to makefun-diff 1.0.0's for the same input.
//!
//! Speed comes from two changes versus the JavaScript entry:
//!   1. The whole algorithm runs as native WASM code (integer line ids,
//!      packed trace slabs, no GC, no string objects in the hot loop).
//!   2. The cases file is parsed inside WASM (zero-copy JSON): the JS
//!      side never pays JSON.parse on the 8.5 MB input, and the line
//!      texts are never copied out of the input buffer.
//!
//! Correctness notes (all verified by fuzzing against the oracle):
//!   * Lines are byte slices. Two lines are equal exactly when their
//!     bytes are equal. The JS side hands this code WTF-8 bytes, and
//!     WTF-8 is injective over UTF-16 code-unit sequences, so byte
//!     equality here is exactly code-unit equality in the oracle.
//!   * The empty text has no lines; a last line without '\n' is a line.
//!   * Every case is answered alone: the intern map and the trace are
//!     built fresh per case, nothing is reused across cases.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

// ---------------------------------------------------------------- FxHash
// A fast multiply-xor hasher for the line-intern map. Written fresh here
// (the classic FxHash shape: rotate-left 5, xor the word, multiply by a
// large odd constant). Only speed depends on it: HashMap checks the real
// byte slices for equality, so a collision costs one comparison, never a
// wrong answer.

const FX_SEED: u64 = 0x51_7c_c1_b7_27_22_0a_95;

#[derive(Default)]
struct FxHasher {
    hash: u64,
    len: u64,
}

impl FxHasher {
    #[inline]
    fn add_word(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_SEED);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        // Mix the total length in so "a" and "a\0" (same padded word)
        // do not collide.
        (self.hash.rotate_left(5) ^ self.len).wrapping_mul(FX_SEED)
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.len += bytes.len() as u64;
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            self.add_word(u64::from_le_bytes(c.try_into().unwrap()));
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut buf = [0u8; 8];
            buf[..rem.len()].copy_from_slice(rem);
            self.add_word(u64::from_le_bytes(buf));
        }
    }
}

type FxBuild = BuildHasherDefault<FxHasher>;
type FxMap<K, V> = HashMap<K, V, FxBuild>;

// ---------------------------------------------------------------- trace cells
// A trace cell stores the x reached on one diagonal after its snake
// (x = old lines consumed), or "invalid" (-1) for a diagonal the search
// never reached. i32 is the direct form; u16 halves the trace traffic
// (x+1 stored, 0 = invalid) and is used when the line counts allow it.

trait Cell: Copy {
    fn pack(x: i32) -> Self;
    fn unpack(self) -> i32;
}

impl Cell for i32 {
    #[inline]
    fn pack(x: i32) -> Self {
        x
    }
    #[inline]
    fn unpack(self) -> i32 {
        self
    }
}

impl Cell for u16 {
    #[inline]
    fn pack(x: i32) -> Self {
        if x < 0 {
            0
        } else {
            (x + 1) as u16
        }
    }
    #[inline]
    fn unpack(self) -> i32 {
        if self == 0 {
            -1
        } else {
            (self - 1) as i32
        }
    }
}

// One trace slab: 4,194,304 cells (16 MiB for i32, 8 MiB for u16).
const SLAB_LEN: usize = 4_194_304;

/// The packed triangular trace: row d holds d+1 cells (diagonals
/// k = -d, -d+2, ..., d at slots 0..=d). Rows are laid out whole in
/// fixed slabs, never split across slabs, never copied, never moved.
/// A slab's memory is reserved uninitialized (see `new_slab`) because
/// every slot is written before it is ever read.
struct Trace<C: Cell> {
    slabs: Vec<Vec<C>>,
    cur: usize,
    off: usize,
    rows: Vec<(usize, usize)>, // (slab index, offset) per row d
}

fn new_slab<C: Cell>() -> Vec<C> {
    // Reserve capacity without zero-filling: every slot of a row is
    // written during its d-iteration before any read (the backtrack
    // only reads rows 0..=D, all fully written), so uninitialized
    // memory is never observed. C is a plain integer type, so dropping
    // the Vec frees memory without running element destructors.
    let mut v: Vec<C> = Vec::with_capacity(SLAB_LEN);
    unsafe {
        v.set_len(SLAB_LEN);
    }
    v
}

impl<C: Cell> Trace<C> {
    fn new() -> Self {
        Trace {
            slabs: vec![new_slab::<C>()],
            cur: 0,
            off: 0,
            rows: Vec::new(),
        }
    }

    /// Reserve row d (d+1 cells); returns (slab index, offset).
    #[inline]
    fn alloc_row(&mut self, d: usize) -> (usize, usize) {
        let len = d + 1;
        if self.off + len > SLAB_LEN {
            self.slabs.push(new_slab::<C>());
            self.cur = self.slabs.len() - 1;
            self.off = 0;
        }
        let r = (self.cur, self.off);
        self.off += len;
        self.rows.push(r);
        r
    }

    /// Raw pointer to row d's first cell. Rows are disjoint ranges, so
    /// holding a prev-row pointer while writing the current row is safe.
    #[inline]
    unsafe fn row_ptr(&self, d: usize) -> *const C {
        let (s, o) = self.rows[d];
        self.slabs[s].as_ptr().add(o)
    }

    /// Raw mutable pointer to row d's first cell.
    #[inline]
    unsafe fn row_mut_ptr(&mut self, d: usize) -> *mut C {
        let (s, o) = self.rows[d];
        self.slabs[s].as_mut_ptr().add(o)
    }
}

// ---------------------------------------------------------------- lines
// A text is cut after every '\n' (the only separator; '\r' stays part
// of its line); a last line without '\n' is a line too; the empty text
// has no lines. Lines are (start, end) spans into the text's bytes,
// end included when the line ends in '\n'.

/// Count the lines of a text without building the spans (fast path for
/// identical texts).
fn count_lines(text: &[u8]) -> usize {
    let mut n = 0usize;
    for &b in text {
        if b == b'\n' {
            n += 1;
        }
    }
    if !text.is_empty() && text[text.len() - 1] != b'\n' {
        n += 1;
    }
    n
}

/// Positions of every '\n' in `text`, found 8 bytes at a time (SWAR:
/// xor with 0x0A everywhere, then the zero-byte test).
fn find_newlines(text: &[u8], out: &mut Vec<usize>) {
    out.clear();
    let mut chunks = text.chunks_exact(8);
    let mut base = 0usize;
    for c in &mut chunks {
        let w = u64::from_le_bytes(c.try_into().unwrap()) ^ 0x0a0a_0a0a_0a0a_0a0a;
        // Set bit 7 of a byte exactly when that byte is zero.
        let mut has = (w.wrapping_sub(0x0101_0101_0101_0101)) & !w & 0x8080_8080_8080_8080;
        while has != 0 {
            let bit = has.trailing_zeros() as usize;
            out.push(base + bit / 8);
            has &= has - 1;
        }
        base += 8;
    }
    for (i, &b) in chunks.remainder().iter().enumerate() {
        if b == b'\n' {
            out.push(base + i);
        }
    }
}

/// Line spans of a text, from its '\n' positions.
fn split_lines(text: &[u8], nl: &[usize]) -> Vec<(usize, usize)> {
    let mut lines = Vec::with_capacity(nl.len() + 1);
    let mut pos = 0usize;
    for &p in nl {
        lines.push((pos, p + 1));
        pos = p + 1;
    }
    if pos < text.len() {
        lines.push((pos, text.len()));
    }
    lines
}

// ---------------------------------------------------------------- Myers
// Operation kinds inside the middle edit script.
const KEEP: u8 = 0;
const DEL: u8 = 1;
const INS: u8 = 2;

const CONTEXT: usize = 3;
const MERGE_GAP: usize = 2 * CONTEXT; // 6

/// The middle edit script of the trimmed texts, as merged runs
/// [(kind, count)] with kind KEEP / DEL / INS, in order. `old_ids` /
/// `new_ids` are the canonical ids of the trimmed lines. This is the
/// same search makefun-diff runs (after its own prefix/suffix trim):
/// forward greedy Myers, one diagonal's furthest x per (d, k), the
/// deletion winning when deletion and insertion reach the same point,
/// no diagonal pruned at the edges, snakes followed as far as they go.
/// The trace is the packed triangular trace: row d holds d+1 cells.
fn myers_runs<C: Cell>(old_ids: &[u32], new_ids: &[u32]) -> Vec<(u8, u32)> {
    let n = old_ids.len() as i32;
    let m = new_ids.len() as i32;
    let mut trace = Trace::<C>::new();
    let mut d_found: i32 = -1;
    let mut end_idx: i32 = -1;
    let max_d = n + m;
    let mut d: i32 = 0;
    while d <= max_d {
        trace.alloc_row(d as usize);
        if d == 0 {
            let mut x: i32 = 0;
            while x < n && x < m && old_ids[x as usize] == new_ids[x as usize] {
                x += 1;
            }
            unsafe {
                *trace.row_mut_ptr(0).add(0) = C::pack(x);
            }
            if x >= n && x >= m {
                d_found = 0;
                end_idx = 0;
                break;
            }
            d += 1;
            continue;
        }
        let prev = unsafe { trace.row_ptr((d - 1) as usize) };
        let cur = unsafe { trace.row_mut_ptr(d as usize) };
        // idx = 0 (k = -d): insertion only, from the previous row's first entry.
        let mut k = -d;
        unsafe {
            let pi = (*prev.add(0)).unpack();
            let mut x = -1i32;
            if pi >= 0 && pi - k <= m {
                x = pi;
                let y_lim = m + k;
                while x < n && x < y_lim && old_ids[x as usize] == new_ids[(x - k) as usize] {
                    x += 1;
                }
            }
            *cur.add(0) = C::pack(x);
            if x >= n && x - k >= m {
                d_found = d;
                end_idx = 0;
                break;
            }
        }
        // Middle diagonals 1..d-1: both candidates, deletion wins ties.
        let mut idx: i32 = 1;
        while idx < d {
            k += 2;
            unsafe {
                let pd = (*prev.add((idx - 1) as usize)).unpack();
                let mut x = -1i32;
                if pd >= 0 && pd < n {
                    let x_del = pd + 1;
                    let pi = (*prev.add(idx as usize)).unpack();
                    if pi >= 0 && pi - k <= m {
                        x = if x_del >= pi { x_del } else { pi };
                    } else {
                        x = x_del;
                    }
                } else {
                    let pi = (*prev.add(idx as usize)).unpack();
                    if pi >= 0 && pi - k <= m {
                        x = pi;
                    }
                }
                if x >= 0 {
                    let y_lim = m + k;
                    while x < n && x < y_lim && old_ids[x as usize] == new_ids[(x - k) as usize] {
                        x += 1;
                    }
                }
                *cur.add(idx as usize) = C::pack(x);
                if x >= n && x - k >= m {
                    d_found = d;
                    end_idx = idx;
                    break;
                }
            }
            idx += 1;
        }
        if d_found >= 0 {
            break;
        }
        // idx = d (k = d): deletion only, from the previous row's last entry.
        k = d;
        unsafe {
            let pd = (*prev.add((d - 1) as usize)).unpack();
            let mut x = -1i32;
            if pd >= 0 && pd < n {
                x = pd + 1;
                let y_lim = m + k;
                while x < n && x < y_lim && old_ids[x as usize] == new_ids[(x - k) as usize] {
                    x += 1;
                }
            }
            *cur.add(d as usize) = C::pack(x);
            if x >= n && x - k >= m {
                d_found = d;
                end_idx = d;
            }
        }
        // No cell of row d+1 can reach the end: its diagonals have the
        // opposite parity to d+1's, while the end diagonal n-m has d's
        // parity. So once D is found, the search is over.
        if d_found >= 0 {
            break;
        }
        d += 1;
    }

    // ---- backtrack: rebuild the script from the trace ----
    backtrack_from_trace(&trace, d_found, end_idx, n, m)
}

/// Rebuild the middle edit script from a completed trace: walk back
/// from (D, end_idx) to row 0, re-evaluating the forward choice
/// (deletion-first tie-break) at every step, then reverse and merge.
fn backtrack_from_trace<C: Cell>(
    trace: &Trace<C>,
    d_found: i32,
    end_idx: i32,
    n: i32,
    m: i32,
) -> Vec<(u8, u32)> {
    // rev holds (kind, count) pairs in reverse chronological order.
    let mut rev: Vec<(u8, u32)> = Vec::new();
    let mut dd = d_found;
    let mut idx = end_idx;
    let mut x = n;
    while dd > 0 {
        let k = 2 * idx - dd;
        let prev = unsafe { trace.row_ptr((dd - 1) as usize) };
        let mut del_valid = false;
        let mut ins_valid = false;
        let mut x_del = -1i32;
        let mut x_ins = -1i32;
        if idx > 0 {
            let pd = unsafe { (*prev.add((idx - 1) as usize)).unpack() };
            if pd >= 0 && pd < n {
                del_valid = true;
                x_del = pd + 1;
            }
        }
        if idx < dd {
            let pi = unsafe { (*prev.add(idx as usize)).unpack() };
            if pi >= 0 && pi - k <= m {
                ins_valid = true;
                x_ins = pi;
            }
        }
        let is_del = del_valid && (!ins_valid || x_del >= x_ins);
        let x_pre = if is_del { x_del } else { x_ins };
        let snake = x - x_pre;
        if snake > 0 {
            rev.push((KEEP, snake as u32));
        }
        if is_del {
            rev.push((DEL, 1));
            x = x_pre - 1;
            idx -= 1;
        } else {
            rev.push((INS, 1));
            x = x_pre;
        }
        dd -= 1;
    }
    // Row 0's snake, from (0, 0) to (x, y): all kept lines.
    if x > 0 {
        rev.push((KEEP, x as u32));
    }

    // Reverse and merge consecutive runs of the same kind.
    let mut runs: Vec<(u8, u32)> = Vec::new();
    for &(kind, count) in rev.iter().rev() {
        if let Some(last) = runs.last_mut() {
            if last.0 == kind {
                last.1 += count;
                continue;
            }
        }
        runs.push((kind, count));
    }
    runs
}

// ---------------------------------------------------------------- SIMD Myers
// The same forward search, but the middle diagonals of each row are
// computed four at a time with i32x4 SIMD. The recurrence only reads
// the previous row, so the four lanes of a group are independent; the
// snakes stay scalar (short and data-dependent). Built only when the
// module is compiled with -C target-feature=+simd128.

#[cfg(target_feature = "simd128")]
fn myers_runs_simd(old_ids: &[u32], new_ids: &[u32]) -> Vec<(u8, u32)> {
    use std::arch::wasm32::*;
    let n = old_ids.len() as i32;
    let m = new_ids.len() as i32;
    let mut trace = Trace::<i32>::new();
    let mut d_found: i32 = -1;
    let mut end_idx: i32 = -1;
    let max_d = n + m;
    let vzero = i32x4_splat(0);
    let vone = i32x4_splat(1);
    let vneg1 = i32x4_splat(-1);
    let vn = i32x4_splat(n);
    let vm = i32x4_splat(m);
    let mut d: i32 = 0;
    while d <= max_d {
        trace.alloc_row(d as usize);
        if d == 0 {
            let mut x: i32 = 0;
            while x < n && x < m && old_ids[x as usize] == new_ids[x as usize] {
                x += 1;
            }
            unsafe {
                *trace.row_mut_ptr(0).add(0) = x;
            }
            if x >= n && x >= m {
                d_found = 0;
                end_idx = 0;
                break;
            }
            d += 1;
            continue;
        }
        let prev = unsafe { trace.row_ptr((d - 1) as usize) };
        let cur = unsafe { trace.row_mut_ptr(d as usize) };
        // idx = 0 (k = -d): insertion only.
        let mut k = -d;
        unsafe {
            let pi = *prev.add(0);
            let mut x = -1i32;
            if pi >= 0 && pi - k <= m {
                x = pi;
                let y_lim = m + k;
                while x < n && x < y_lim && old_ids[x as usize] == new_ids[(x - k) as usize] {
                    x += 1;
                }
            }
            *cur.add(0) = x;
            if x >= n && x - k >= m {
                d_found = d;
                end_idx = 0;
                break;
            }
        }
        // Middle diagonals in SIMD groups of 4, then a scalar remainder.
        let mut idx: i32 = 1;
        while idx + 3 < d {
            unsafe {
                let vpd = v128_load(prev.add((idx - 1) as usize) as *const v128);
                let vpi = v128_load(prev.add(idx as usize) as *const v128);
                let k0 = 2 * idx - d;
                let karr = [k0, k0 + 2, k0 + 4, k0 + 6];
                let vk = v128_load(karr.as_ptr() as *const v128);
                // delValid = pd >= 0 && pd < n;  xDel = pd + 1.
                let del_valid = v128_and(i32x4_ge(vpd, vzero), i32x4_lt(vpd, vn));
                let x_del = i32x4_add(vpd, vone);
                // insValid = pi >= 0 && pi - k <= m;  xIns = pi.
                let ins_valid = v128_and(
                    i32x4_ge(vpi, vzero),
                    i32x4_le(i32x4_sub(vpi, vk), vm),
                );
                // x = delValid ? (insValid ? max(xDel, xIns) : xDel)
                //             : (insValid ? xIns : -1).
                let inner = v128_bitselect(i32x4_max(x_del, vpi), x_del, ins_valid);
                let x_if_ins = v128_bitselect(vpi, vneg1, ins_valid);
                let vx = v128_bitselect(inner, x_if_ins, del_valid);
                let mut tmp = [0i32; 4];
                v128_store(tmp.as_mut_ptr() as *mut v128, vx);
                for j in 0..4 {
                    let kj = k0 + 2 * j as i32;
                    let mut x = tmp[j];
                    if x >= 0 {
                        let y_lim = m + kj;
                        while x < n && x < y_lim && old_ids[x as usize] == new_ids[(x - kj) as usize] {
                            x += 1;
                        }
                        tmp[j] = x;
                        if x >= n && x - kj >= m && d_found < 0 {
                            d_found = d;
                            end_idx = idx + j as i32;
                        }
                    }
                }
                v128_store(cur.add(idx as usize) as *mut v128, v128_load(tmp.as_ptr() as *const v128));
            }
            if d_found >= 0 {
                break;
            }
            idx += 4;
        }
        if d_found >= 0 {
            break;
        }
        // Scalar remainder of the middle diagonals.
        while idx < d {
            k = 2 * idx - d;
            unsafe {
                let pd = *prev.add((idx - 1) as usize);
                let mut x = -1i32;
                if pd >= 0 && pd < n {
                    let x_del = pd + 1;
                    let pi = *prev.add(idx as usize);
                    if pi >= 0 && pi - k <= m {
                        x = if x_del >= pi { x_del } else { pi };
                    } else {
                        x = x_del;
                    }
                } else {
                    let pi = *prev.add(idx as usize);
                    if pi >= 0 && pi - k <= m {
                        x = pi;
                    }
                }
                if x >= 0 {
                    let y_lim = m + k;
                    while x < n && x < y_lim && old_ids[x as usize] == new_ids[(x - k) as usize] {
                        x += 1;
                    }
                }
                *cur.add(idx as usize) = x;
                if x >= n && x - k >= m {
                    d_found = d;
                    end_idx = idx;
                    break;
                }
            }
            idx += 1;
        }
        if d_found >= 0 {
            break;
        }
        // idx = d (k = d): deletion only.
        k = d;
        unsafe {
            let pd = *prev.add((d - 1) as usize);
            let mut x = -1i32;
            if pd >= 0 && pd < n {
                x = pd + 1;
                let y_lim = m + k;
                while x < n && x < y_lim && old_ids[x as usize] == new_ids[(x - k) as usize] {
                    x += 1;
                }
            }
            *cur.add(d as usize) = x;
            if x >= n && x - k >= m {
                d_found = d;
                end_idx = d;
            }
        }
        if d_found >= 0 {
            break;
        }
        d += 1;
    }
    backtrack_from_trace(&trace, d_found, end_idx, n, m)
}

/// Without +simd128 the SIMD entry point is just the scalar search.
#[cfg(not(target_feature = "simd128"))]
fn myers_runs_simd(old_ids: &[u32], new_ids: &[u32]) -> Vec<(u8, u32)> {
    myers_runs::<i32>(old_ids, new_ids)
}

fn push_run(runs: &mut Vec<(u8, u32)>, kind: u8, count: u32) {
    if count == 0 {
        return;
    }
    if let Some(last) = runs.last_mut() {
        if last.0 == kind {
            last.1 += count;
            return;
        }
    }
    runs.push((kind, count));
}

/// Append a decimal integer to a byte buffer (no allocation).
fn push_u(out: &mut Vec<u8>, mut v: usize) {
    if v == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    out.extend_from_slice(&buf[i..]);
}

/// A patch line: its op, the line, a newline, and '%' on a line of its
/// own when the line had none.
#[inline]
fn push_written(out: &mut Vec<u8>, op: u8, text: &[u8], span: (usize, usize)) {
    out.push(op);
    out.extend_from_slice(&text[span.0..span.1]);
    if text[span.1 - 1] != b'\n' {
        out.push(b'\n');
        out.extend_from_slice(b"%\n");
    }
}

/// makefun-diff 1.0.0's answer for one case's input: its own patch of
/// { old, new }, as bytes. `old` and `new` are the texts as WTF-8 bytes
/// (byte equality here is code-unit equality in the oracle).
pub fn diff_patch(old: &[u8], new: &[u8]) -> Vec<u8> {
    // Fast path: identical texts are the header alone.
    if old == new {
        let n = count_lines(old);
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(b"makefun-diff/1 old=");
        push_u(&mut out, n);
        out.extend_from_slice(b" new=");
        push_u(&mut out, n);
        out.extend_from_slice(b" hunks=0 deleted=0 inserted=0\n");
        return out;
    }

    let mut nl_a = Vec::new();
    find_newlines(old, &mut nl_a);
    let mut nl_b = Vec::new();
    find_newlines(new, &mut nl_b);
    let a = split_lines(old, &nl_a);
    let b = split_lines(new, &nl_b);
    let n_total = a.len();
    let m_total = b.len();

    // The common prefix, then the common suffix of what is left.
    let mut prefix = 0usize;
    while prefix < n_total
        && prefix < m_total
        && old[a[prefix].0..a[prefix].1] == new[b[prefix].0..b[prefix].1]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < n_total - prefix
        && suffix < m_total - prefix
        && old[a[n_total - 1 - suffix].0..a[n_total - 1 - suffix].1]
            == new[b[m_total - 1 - suffix].0..b[m_total - 1 - suffix].1]
    {
        suffix += 1;
    }
    let n = n_total - prefix - suffix;
    let m = m_total - prefix - suffix;

    // The middle edit script, as merged runs.
    let mid: Vec<(u8, u32)>;
    if n == 0 {
        mid = if m > 0 { vec![(INS, m as u32)] } else { vec![] };
    } else if m == 0 {
        mid = vec![(DEL, n as u32)];
    } else {
        // Canonicalize the trimmed lines to u32 ids (bijection, 0%
        // collision). Fresh map per case: nothing is shared across cases.
        let mut ids: FxMap<&[u8], u32> = FxMap::default();
        let mut next_id: u32 = 0;
        let mut old_ids = vec![0u32; n];
        for i in 0..n {
            let (s, e) = a[prefix + i];
            let line = &old[s..e];
            let id = *ids.entry(line).or_insert_with(|| {
                let id = next_id;
                next_id += 1;
                id
            });
            old_ids[i] = id;
        }
        let mut new_ids = vec![0u32; m];
        for i in 0..m {
            let (s, e) = b[prefix + i];
            let line = &new[s..e];
            let id = *ids.entry(line).or_insert_with(|| {
                let id = next_id;
                next_id += 1;
                id
            });
            new_ids[i] = id;
        }
        // Dispatch: the u16 trace halves the trace traffic when the
        // line counts allow it; the SIMD search vectorizes the middle
        // diagonals four at a time. Defaults are the scalar i32 search;
        // the benchmark picks the winner (see the exported setters).
        let use_u16 = USE_U16.load(std::sync::atomic::Ordering::Relaxed) && n < 65534 && m < 65534;
        let use_simd = USE_SIMD.load(std::sync::atomic::Ordering::Relaxed);
        mid = if use_u16 {
            myers_runs::<u16>(&old_ids, &new_ids)
        } else if use_simd {
            myers_runs_simd(&old_ids, &new_ids)
        } else {
            myers_runs::<i32>(&old_ids, &new_ids)
        };
    }

    // The full script: kept prefix, middle, kept suffix.
    let mut runs: Vec<(u8, u32)> = Vec::new();
    push_run(&mut runs, KEEP, prefix as u32);
    for &(kind, count) in &mid {
        push_run(&mut runs, kind, count);
    }
    push_run(&mut runs, KEEP, suffix as u32);

    // The change runs: each a stretch of deletions and insertions
    // between two kept lines, at old line o and new line p.
    // (o, p, dels, ins)
    let mut changes: Vec<(usize, usize, u32, u32)> = Vec::new();
    let mut o = 0usize;
    let mut p = 0usize;
    let mut deleted: u32 = 0;
    let mut inserted: u32 = 0;
    for &(kind, count) in &runs {
        if kind == KEEP {
            o += count as usize;
            p += count as usize;
            continue;
        }
        let need_new = match changes.last() {
            None => true,
            Some(&(co, cp, cdels, cins)) => {
                !(co + cdels as usize == o && cp + cins as usize == p)
            }
        };
        if need_new {
            changes.push((o, p, 0, 0));
        }
        let c = changes.last_mut().unwrap();
        if kind == DEL {
            c.2 += count;
            o += count as usize;
            deleted += count;
        } else {
            c.3 += count;
            p += count as usize;
            inserted += count;
        }
    }

    // The hunks: change runs at most MERGE_GAP kept lines apart share one.
    let mut hunks: Vec<Vec<usize>> = Vec::new();
    for (ci, c) in changes.iter().enumerate() {
        let merge = match hunks.last() {
            Some(h) => {
                let prev = &changes[h[h.len() - 1]];
                c.0 - (prev.0 + prev.2 as usize) <= MERGE_GAP
            }
            None => false,
        };
        if merge {
            hunks.last_mut().unwrap().push(ci);
        } else {
            hunks.push(vec![ci]);
        }
    }

    let mut out: Vec<u8> = Vec::with_capacity(1 << 20);
    out.extend_from_slice(b"makefun-diff/1 old=");
    push_u(&mut out, n_total);
    out.extend_from_slice(b" new=");
    push_u(&mut out, m_total);
    out.extend_from_slice(b" hunks=");
    push_u(&mut out, hunks.len());
    out.extend_from_slice(b" deleted=");
    push_u(&mut out, deleted as usize);
    out.extend_from_slice(b" inserted=");
    push_u(&mut out, inserted as usize);
    out.push(b'\n');
    for h in &hunks {
        let first = &changes[h[0]];
        let last = &changes[h[h.len() - 1]];
        let old_start = first.0.saturating_sub(CONTEXT);
        let new_start = first.1 - (first.0 - old_start);
        let after = CONTEXT.min(n_total - (last.0 + last.2 as usize));
        let old_end = last.0 + last.2 as usize + after;
        let new_end = last.1 + last.3 as usize + after;
        out.push(b'@');
        out.push(b' ');
        push_u(&mut out, old_start + 1);
        out.push(b' ');
        push_u(&mut out, old_end - old_start);
        out.push(b' ');
        push_u(&mut out, new_start + 1);
        out.push(b' ');
        push_u(&mut out, new_end - new_start);
        out.push(b'\n');
        let mut at = old_start;
        for &ci in h {
            let c = &changes[ci];
            while at < c.0 {
                push_written(&mut out, b'=', old, a[at]);
                at += 1;
            }
            for i in 0..c.2 as usize {
                push_written(&mut out, b'-', old, a[c.0 + i]);
            }
            for i in 0..c.3 as usize {
                push_written(&mut out, b'+', new, b[c.1 + i]);
            }
            at = c.0 + c.2 as usize;
        }
        while at < old_end {
            push_written(&mut out, b'=', old, a[at]);
            at += 1;
        }
    }
    out
}

// ---------------------------------------------------------------- JSON
// Minimal JSON handling for the cases file, written fresh here. The
// file is a JSON array of {"id", "input": {"old", "new"}}; the scanner
// walks its tokens, finds the "old" / "new" string values in order,
// and unescapes each in place (unescaped output is never longer than
// its escaped span, so writing back over the same bytes is safe and
// later spans are untouched). No JSON value is ever copied: the diff
// works on slices of the input buffer itself.

fn skip_ws(buf: &[u8], mut i: usize) -> usize {
    while i < buf.len() {
        match buf[i] {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            _ => break,
        }
    }
    i
}

/// The content span of the JSON string starting at `quote_at` (the
/// index of its opening '"'): (content_start, content_end,
/// index_after_closing_quote). None when unterminated.
fn string_span(buf: &[u8], quote_at: usize) -> Option<(usize, usize, usize)> {
    let mut j = quote_at + 1;
    while j < buf.len() {
        match buf[j] {
            b'\\' => j += 2,
            b'"' => return Some((quote_at + 1, j, j + 1)),
            _ => j += 1,
        }
    }
    None
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

fn hex4(buf: &[u8], at: usize) -> Option<u32> {
    let mut v = 0u32;
    for k in 0..4 {
        v = (v << 4) | hex_val(*buf.get(at + k)?)?;
    }
    Some(v)
}

/// Encode a Unicode scalar value as UTF-8 at buf[w]; returns bytes written.
fn encode_utf8(cp: u32, buf: &mut [u8], w: usize) -> usize {
    if cp < 0x80 {
        buf[w] = cp as u8;
        1
    } else if cp < 0x800 {
        buf[w] = 0xC0 | (cp >> 6) as u8;
        buf[w + 1] = 0x80 | (cp & 0x3F) as u8;
        2
    } else if cp < 0x10000 {
        buf[w] = 0xE0 | (cp >> 12) as u8;
        buf[w + 1] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        buf[w + 2] = 0x80 | (cp & 0x3F) as u8;
        3
    } else {
        buf[w] = 0xF0 | (cp >> 18) as u8;
        buf[w + 1] = 0x80 | ((cp >> 12) & 0x3F) as u8;
        buf[w + 2] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        buf[w + 3] = 0x80 | (cp & 0x3F) as u8;
        4
    }
}

/// Encode a lone surrogate as WTF-8 (3 bytes ED A0 80..ED BF BF).
/// WTF-8 is injective over UTF-16 code-unit sequences, so byte
/// equality here stays exactly code-unit equality in the oracle.
fn encode_wtf8(cp: u32, buf: &mut [u8], w: usize) -> usize {
    buf[w] = 0xED;
    buf[w + 1] = 0xA0 | ((cp >> 6) & 0x0F) as u8;
    buf[w + 2] = 0x80 | (cp & 0x3F) as u8;
    3
}

/// Unescape the JSON string content buf[start..end] in place; returns
/// the new end (exclusive) of the unescaped content starting at start.
/// The write pointer never passes the read pointer (every escape
/// shrinks or keeps its length), so no unread byte is ever clobbered.
fn unescape_in_place(buf: &mut [u8], start: usize, end: usize) -> Option<usize> {
    let mut r = start;
    let mut w = start;
    while r < end {
        let b = buf[r];
        if b != b'\\' {
            buf[w] = b;
            w += 1;
            r += 1;
            continue;
        }
        // An escape: the byte after the backslash decides.
        let e = *buf.get(r + 1)?;
        match e {
            b'"' => {
                buf[w] = b'"';
                w += 1;
                r += 2;
            }
            b'\\' => {
                buf[w] = b'\\';
                w += 1;
                r += 2;
            }
            b'/' => {
                buf[w] = b'/';
                w += 1;
                r += 2;
            }
            b'b' => {
                buf[w] = 0x08;
                w += 1;
                r += 2;
            }
            b'f' => {
                buf[w] = 0x0C;
                w += 1;
                r += 2;
            }
            b'n' => {
                buf[w] = b'\n';
                w += 1;
                r += 2;
            }
            b'r' => {
                buf[w] = b'\r';
                w += 1;
                r += 2;
            }
            b't' => {
                buf[w] = b'\t';
                w += 1;
                r += 2;
            }
            b'u' => {
                let cp = hex4(buf, r + 2)?;
                let mut adv = 6; // \uXXXX
                if (0xD800..0xDC00).contains(&cp) {
                    // High surrogate: combine with a following low one.
                    if buf.get(r + 6) == Some(&b'\\') && buf.get(r + 7) == Some(&b'u') {
                        if let Some(lo) = hex4(buf, r + 8) {
                            if (0xDC00..0xE000).contains(&lo) {
                                let c = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                w += encode_utf8(c, buf, w);
                                adv = 12;
                            } else {
                                w += encode_wtf8(cp, buf, w);
                            }
                        } else {
                            w += encode_wtf8(cp, buf, w);
                        }
                    } else {
                        w += encode_wtf8(cp, buf, w);
                    }
                } else if (0xDC00..0xE000).contains(&cp) {
                    w += encode_wtf8(cp, buf, w);
                } else {
                    w += encode_utf8(cp, buf, w);
                }
                r += adv;
            }
            _ => return None,
        }
    }
    Some(w)
}

/// The (old, new) spans of every case in the cases file, unescaped in
/// place. Ranges are plain offsets, so they stay valid after the
/// buffer is mutated.
fn extract_cases(
    buf: &mut [u8],
) -> Option<Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>> {
    let len = buf.len();
    let mut cases = Vec::new();
    let mut cur_old: Option<std::ops::Range<usize>> = None;
    let mut cur_new: Option<std::ops::Range<usize>> = None;
    let mut i = 0usize;
    while i < len {
        if buf[i] != b'"' {
            i += 1;
            continue;
        }
        let (cs, ce, after) = string_span(buf, i)?;
        let j = skip_ws(buf, after);
        if j < len && buf[j] == b':' {
            // A key. Only "old" / "new" matter. Decide which before
            // the mutable unescape below (the key borrows buf).
            let is_old = &buf[cs..ce] == b"old";
            let is_new = !is_old && &buf[cs..ce] == b"new";
            if is_old || is_new {
                let mut k = skip_ws(buf, j + 1);
                if k >= len || buf[k] != b'"' {
                    return None;
                }
                let (vs, ve, vafter) = string_span(buf, k)?;
                let new_end = unescape_in_place(buf, vs, ve)?;
                let range = vs..new_end;
                if is_old {
                    cur_old = Some(range);
                } else {
                    cur_new = Some(range);
                }
                if cur_old.is_some() && cur_new.is_some() {
                    let o = cur_old.take().unwrap();
                    let n = cur_new.take().unwrap();
                    cases.push((o, n));
                }
                k = vafter;
                i = k;
                continue;
            }
        }
        i = after;
    }
    Some(cases)
}

fn hex_digit(v: u8) -> u8 {
    if v < 10 {
        b'0' + v
    } else {
        b'a' + (v - 10)
    }
}

fn push_hex4(out: &mut Vec<u8>, mut v: u32) {
    let mut buf = [0u8; 4];
    for i in (0..4).rev() {
        buf[i] = hex_digit((v & 0xF) as u8);
        v >>= 4;
    }
    out.extend_from_slice(&buf);
}

/// Append `s` as a JSON string literal, escaped exactly the way
/// JSON.stringify escapes it (so the bytes match what the JS driver
/// would write): '"' and '\\' escaped, control bytes as \b \f \n \r
/// \t or \u00XX, lone surrogates (WTF-8 triples) as \uXXXX, and
/// U+2028/U+2029 as \u2028/\u2029; every other byte passes through.
fn escape_json_string(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    let mut i = 0usize;
    while i < s.len() {
        let b = s[i];
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1F => {
                out.extend_from_slice(b"\\u00");
                out.push(hex_digit(b >> 4));
                out.push(hex_digit(b & 0x0F));
            }
            // WTF-8 lone surrogate ED A0 80..ED BF BF -> \uD800..\uDFFF.
            0xED if i + 2 < s.len() && (s[i + 1] & 0xF0) == 0xA0 => {
                let cp = 0xD800 + (((s[i + 1] & 0x0F) as u32) << 6) + ((s[i + 2] & 0x3F) as u32);
                out.extend_from_slice(b"\\u");
                push_hex4(out, cp);
                i += 3;
                continue;
            }
            // U+2028 / U+2029 (E2 80 A8 / A9) -> \u2028 / \u2029.
            0xE2 if i + 2 < s.len() && s[i + 1] == 0x80 && (s[i + 2] == 0xA8 || s[i + 2] == 0xA9)
            => {
                out.extend_from_slice(if s[i + 2] == 0xA8 {
                    b"\\u2028"
                } else {
                    b"\\u2029"
                });
                i += 3;
                continue;
            }
            _ => out.push(b),
        }
        i += 1;
    }
    out.push(b'"');
}

/// Answer every case of the cases file at once: parse, diff each case
/// alone (fresh intern map and trace per case), and build the
/// answers.json bytes (a JSON array of the patch strings, in order).
/// Returns None when the file does not parse.
fn solve_all_inner(json: &mut [u8]) -> Option<(Vec<u8>, u32)> {
    let cases = extract_cases(json)?;
    if cases.is_empty() {
        return None;
    }
    let count = cases.len() as u32;
    let mut out: Vec<u8> = Vec::with_capacity(1 << 21);
    out.push(b'[');
    for (ci, (o_range, n_range)) in cases.iter().enumerate() {
        let (os, oe) = (o_range.start, o_range.end);
        let (ns, ne) = (n_range.start, n_range.end);
        let patch = {
            let old = &json[os..oe];
            let new = &json[ns..ne];
            diff_patch(old, new)
        };
        if ci > 0 {
            out.push(b',');
        }
        escape_json_string(&mut out, &patch);
    }
    out.push(b']');
    Some((out, count))
}

// ---------------------------------------------------------------- exports
// Minimal C ABI for the JS glue. All pointers are offsets into the
// module's linear memory. Out-parameters are u32 cells the caller
// allocates (12 bytes for ptr, len, flags).

/// Search-variant switches (benchmarking hooks; the shipped defaults
/// are set after the benchmark picks the winner).
static USE_SIMD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static USE_U16: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Select the SIMD forward search (1) or the scalar search (0).
#[no_mangle]
pub extern "C" fn set_use_simd(v: u32) {
    USE_SIMD.store(v != 0, std::sync::atomic::Ordering::Relaxed);
}

/// Select the u16 trace (1) or the i32 trace (0). Ignored when the
/// line counts do not fit u16.
#[no_mangle]
pub extern "C" fn set_use_u16(v: u32) {
    USE_U16.store(v != 0, std::sync::atomic::Ordering::Relaxed);
}

/// Allocate `size` uninitialized bytes; returns the pointer. The JS
/// side overwrites all of them before any read.
#[no_mangle]
pub extern "C" fn alloc(size: u32) -> u32 {
    let mut v: Vec<u8> = Vec::with_capacity(size as usize);
    let p = v.as_mut_ptr() as u32;
    std::mem::forget(v);
    p
}

/// Free a buffer from `alloc` (capacity == size by construction).
#[no_mangle]
pub extern "C" fn dealloc(ptr: u32, size: u32) {
    if ptr == 0 {
        return;
    }
    unsafe {
        let _ = Vec::from_raw_parts(ptr as *mut u8, 0, size as usize);
    }
}

/// Free a leaked output buffer from solve_one / solve_all (capacity
/// was shrunk to its length before leaking, so len == capacity).
#[no_mangle]
pub extern "C" fn free_output(ptr: u32, len: u32) {
    if ptr == 0 {
        return;
    }
    unsafe {
        let _ = Vec::from_raw_parts(ptr as *mut u8, len as usize, len as usize);
    }
}

fn has_non_ascii(bytes: &[u8]) -> u32 {
    if bytes.iter().any(|&b| b >= 0x80) {
        1
    } else {
        0
    }
}

fn leak_output(mut v: Vec<u8>) -> (u32, u32) {
    v.shrink_to_fit();
    let p = v.as_mut_ptr() as u32;
    let l = v.len() as u32;
    std::mem::forget(v);
    (p, l)
}

fn write_out(out_ptr: u32, out_len: u32, out_flags: u32, out_count: u32, p: u32, l: u32, flags: u32, count: u32) {
    unsafe {
        *(out_ptr as *mut u32) = p;
        *(out_len as *mut u32) = l;
        *(out_flags as *mut u32) = flags;
        *(out_count as *mut u32) = count;
    }
}

/// Diff one case: old/new are WTF-8 bytes in linear memory. Writes the
/// patch's (ptr, len, flags, count=1) to the out-cells. Returns 0 on success.
#[no_mangle]
pub extern "C" fn solve_one(
    old_ptr: u32,
    old_len: u32,
    new_ptr: u32,
    new_len: u32,
    out_ptr: u32,
    out_len: u32,
    out_flags: u32,
    out_count: u32,
) -> u32 {
    let old = unsafe { std::slice::from_raw_parts(old_ptr as *const u8, old_len as usize) };
    let new = unsafe { std::slice::from_raw_parts(new_ptr as *const u8, new_len as usize) };
    let patch = diff_patch(old, new);
    let flags = has_non_ascii(&patch);
    let (p, l) = leak_output(patch);
    write_out(out_ptr, out_len, out_flags, out_count, p, l, flags, 1);
    0
}

/// Diff every case of the cases file: the raw file bytes sit in linear
/// memory (parsed and unescaped in place). Writes the answers.json
/// bytes' (ptr, len, flags, count) to the out-cells. Returns 0 on
/// success, 1 when the file does not parse.
#[no_mangle]
pub extern "C" fn solve_all(
    json_ptr: u32,
    json_len: u32,
    out_ptr: u32,
    out_len: u32,
    out_flags: u32,
    out_count: u32,
) -> u32 {
    let json = unsafe { std::slice::from_raw_parts_mut(json_ptr as *mut u8, json_len as usize) };
    match solve_all_inner(json) {
        Some((answers, count)) => {
            let flags = has_non_ascii(&answers);
            let (p, l) = leak_output(answers);
            write_out(out_ptr, out_len, out_flags, out_count, p, l, flags, count);
            0
        }
        None => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn practice_path() -> String {
        let home = std::env::var("HOME").unwrap();
        format!(
            "{}/workspace/bounty-new-27nov-17h/kits/diff-speed-01-kit/diff-speed-01-run-20261126-kit/practice/input/cases.json",
            home
        )
    }

    #[test]
    fn extract_practice() {
        let mut buf = std::fs::read(practice_path()).unwrap();
        let cases = extract_cases(&mut buf).expect("extract_cases returned None");
        assert_eq!(cases.len(), 4, "expected 4 cases, got {}", cases.len());
        for (i, (o, n)) in cases.iter().enumerate() {
            assert!(!o.is_empty() && !n.is_empty(), "case {} empty range", i);
            assert!(buf[o.start] != b'"', "case {} old starts with quote", i);
        }
        println!("extract ok: 4 cases");
    }

    #[test]
    fn solve_all_practice() {
        let mut buf = std::fs::read(practice_path()).unwrap();
        let (answers, count) = solve_all_inner(&mut buf).expect("solve_all_inner None");
        assert_eq!(count, 4);
        // The v3 JS build's answers (parent-verified 4/4 exact) as the
        // byte-exact reference: the escaper must match JSON.stringify.
        let want = std::fs::read("/tmp/ds-r1/answers.json").unwrap();
        assert_eq!(answers, want, "answers differ from the verified v3 output");
    }
}
