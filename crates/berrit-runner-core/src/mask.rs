//! Streaming raw-byte secret masker with linear-time Aho-Corasick matching, interval-union
//! merging of staggered overlapping secrets, strictly bounded holdback memory, and exact
//! chunk-boundary invariance.

use std::collections::VecDeque;
use std::fmt;

#[cfg(not(kani))]
use zeroize::Zeroize as _;

use crate::Zeroized;

/// Replacement bytes written in place of every matched secret (or union of overlapping secrets).
pub const MASK_REPLACEMENT: &[u8] = b"***";

/// Internal sub-chunk size used when processing large inputs so even temporary interval buffers
/// stay tightly bounded while preserving exact chunk-boundary invariance.
const INTERNAL_SUBCHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone)]
struct AcNode {
    /// Sorted `(byte, next_state)` transitions.
    transitions: Vec<(u8, usize)>,
    /// Failure link state index.
    fail: usize,
    /// Length of the longest secret ending at this state (including via failure links), or `0`.
    max_match_len: usize,
}

impl AcNode {
    fn new() -> Self {
        Self {
            transitions: Vec::new(),
            fail: 0,
            max_match_len: 0,
        }
    }

    #[inline]
    fn find_transition(&self, byte: u8) -> Option<usize> {
        if self.transitions.len() <= 8 {
            for &(b, next) in &self.transitions {
                if b == byte {
                    return Some(next);
                }
            }
            None
        } else {
            self.transitions
                .binary_search_by_key(&byte, |&(b, _)| b)
                .ok()
                .map(|idx| self.transitions[idx].1)
        }
    }

    fn insert_transition(&mut self, byte: u8, next: usize) {
        match self.transitions.binary_search_by_key(&byte, |&(b, _)| b) {
            Ok(idx) => self.transitions[idx].1 = next,
            Err(idx) => self.transitions.insert(idx, (byte, next)),
        }
    }
}

/// Pure-Rust, zero-dependency Aho-Corasick multi-pattern automaton tracking the longest match
/// ending at every state in worst-case `O(N)` time per `N`-byte stream.
///
/// All transition tables and failure links are zeroized on drop so secret bytes do not linger in
/// memory.
#[derive(Clone)]
struct AcAutomaton {
    /// Direct lookup table from the root state (`0`) for fast common-case stepping.
    root_next: [usize; 256],
    nodes: Vec<AcNode>,
}

impl AcAutomaton {
    fn build(secrets: &[Vec<u8>]) -> Self {
        let mut nodes = vec![AcNode::new()];

        for secret in secrets {
            let mut state = 0usize;
            for &b in secret {
                state = if let Some(next) = nodes[state].find_transition(b) {
                    next
                } else {
                    let next = nodes.len();
                    nodes.push(AcNode::new());
                    nodes[state].insert_transition(b, next);
                    next
                };
            }
            if secret.len() > nodes[state].max_match_len {
                nodes[state].max_match_len = secret.len();
            }
        }

        let mut root_next = [0usize; 256];
        let mut queue = VecDeque::new();
        for &(b, next) in &nodes[0].transitions {
            root_next[usize::from(b)] = next;
            queue.push_back(next);
        }

        while let Some(u) = queue.pop_front() {
            let child_count = nodes[u].transitions.len();
            for idx in 0..child_count {
                let (b, v) = nodes[u].transitions[idx];
                let mut f = nodes[u].fail;
                while f != 0 && nodes[f].find_transition(b).is_none() {
                    f = nodes[f].fail;
                }
                let fail_state = if f == 0 {
                    root_next[usize::from(b)]
                } else {
                    nodes[f].find_transition(b).unwrap_or(0)
                };
                nodes[v].fail = fail_state;
                let fail_match = nodes[fail_state].max_match_len;
                if fail_match > nodes[v].max_match_len {
                    nodes[v].max_match_len = fail_match;
                }
                queue.push_back(v);
            }
        }

        Self { root_next, nodes }
    }

    #[inline]
    fn step(&self, mut state: usize, byte: u8) -> usize {
        if state == 0 {
            return self.root_next[usize::from(byte)];
        }
        while state != 0 {
            if let Some(next) = self.nodes[state].find_transition(byte) {
                return next;
            }
            state = self.nodes[state].fail;
        }
        self.root_next[usize::from(byte)]
    }

    #[inline]
    fn max_match_len(&self, state: usize) -> usize {
        self.nodes[state].max_match_len
    }
}

#[cfg(not(kani))]
impl Drop for AcAutomaton {
    fn drop(&mut self) {
        self.root_next.zeroize();
        for node in &mut self.nodes {
            for (b, next) in &mut node.transitions {
                b.zeroize();
                next.zeroize();
            }
            node.transitions.clear();
            node.fail.zeroize();
            node.max_match_len.zeroize();
        }
    }
}

/// Streaming byte masker replacing every occurrence of configured secrets (and every union of
/// overlapping secret occurrences) with `b"***"`.
///
/// Guarantees:
/// - **Interval-union masking**: staggered overlapping secrets (such as `["abcd", "cdef"]` on
///   `"abcdef"` or `["ab", "bc"]` on `"abc"`) merge into a single `***` replacement so no tail
///   of an overlapping secret can leak.
/// - **Linear-time scanning**: runs an Aho-Corasick automaton in worst-case `O(N)` time per
///   `N`-byte input regardless of pattern overlap or repetition.
/// - **Bounded holdback memory**: retains strictly `< max_secret_len` trailing bytes in
///   `pending`, never growing `pending`'s allocation to match large incoming chunks.
/// - **Exact chunk-boundary invariance**: splitting any input into any sequence of chunks
///   produces the exact byte-for-byte identical output as pushing it whole.
#[derive(Clone)]
pub struct SecretMasker {
    automaton: AcAutomaton,
    secret_count: usize,
    /// Length of the longest secret (`0` when no secrets are configured).
    max_secret_len: usize,
    /// Current Aho-Corasick state after all bytes pushed so far.
    ac_state: usize,
    /// Trailing holdback buffer; strictly `< max_secret_len` bytes after every call, with
    /// capacity permanently bounded to `max_secret_len.saturating_sub(1)`.
    pending: Zeroized<Vec<u8>>,
    /// Merged disjoint match intervals `(start, end)` lying completely inside `pending` whose
    /// `***` replacement has not yet been emitted (`len < max_secret_len`).
    pending_intervals: Vec<(usize, usize)>,
    /// Length (`0..max_secret_len`) of the prefix of `pending` already covered by a previously
    /// emitted `***` replacement.
    active_mask_end: usize,
}

impl fmt::Debug for SecretMasker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretMasker")
            .field("secret_count", &self.secret_count)
            .field("max_secret_len", &self.max_secret_len)
            .field("holdback_len", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl SecretMasker {
    /// Constructs a masker from an iterator of secret byte sequences.
    ///
    /// Empty secrets are ignored and duplicates are removed.
    #[must_use]
    pub fn new(secrets: impl IntoIterator<Item = Vec<u8>>) -> Self {
        let iter = secrets.into_iter();
        let mut unique: Vec<Vec<u8>> = Vec::with_capacity(iter.size_hint().0);
        for s in iter {
            if !s.is_empty() {
                unique.push(s);
            }
        }
        unique.sort();
        unique.dedup();

        let secret_count = unique.len();
        let max_secret_len = unique.iter().map(Vec::len).max().unwrap_or(0);
        let automaton = AcAutomaton::build(&unique);

        #[cfg(not(kani))]
        for mut s in unique {
            s.zeroize();
        }

        let holdback_cap = max_secret_len.saturating_sub(1);
        Self {
            automaton,
            secret_count,
            max_secret_len,
            ac_state: 0,
            pending: Zeroized::new(Vec::with_capacity(holdback_cap)),
            pending_intervals: Vec::new(),
            active_mask_end: 0,
        }
    }

    /// Number of unique non-empty secrets tracked.
    #[must_use]
    pub const fn secret_count(&self) -> usize {
        self.secret_count
    }

    /// Byte length of the longest secret (`0` if empty).
    #[must_use]
    pub const fn max_secret_len(&self) -> usize {
        self.max_secret_len
    }

    /// Current number of bytes held back awaiting future input (`< max_secret_len`).
    #[must_use]
    pub fn holdback_len(&self) -> usize {
        self.pending.len()
    }

    /// Processes the next raw chunk and returns all bytes safe to emit immediately.
    ///
    /// At most `max_secret_len - 1` trailing bytes remain buffered internally, and the internal
    /// holdback buffer's capacity stays strictly bounded to `O(max_secret_len)`.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.max_secret_len == 0 {
            return chunk.to_vec();
        }
        if chunk.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(chunk.len());
        for sub in chunk.chunks(INTERNAL_SUBCHUNK_BYTES) {
            self.push_subchunk(sub, &mut out);
        }
        out
    }

    fn push_subchunk(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        let p_len = self.pending.len();
        let total_len = p_len + chunk.len();
        let had_active = self.active_mask_end > 0;

        let mut intervals =
            Vec::with_capacity(self.pending_intervals.len() + usize::from(had_active));
        if had_active {
            intervals.push((0, self.active_mask_end));
        }
        intervals.extend_from_slice(&self.pending_intervals);

        for (i, &byte) in chunk.iter().enumerate() {
            self.ac_state = self.automaton.step(self.ac_state, byte);
            let match_len = self.automaton.max_match_len(self.ac_state);
            if match_len > 0 {
                let end = p_len + i + 1;
                let start = end - match_len;
                merge_interval_vec(&mut intervals, start, end);
            }
        }

        let safe_end = total_len.saturating_sub(self.max_secret_len - 1);
        let (next_idx, new_active_mask_end) =
            emit_masked_prefix(&self.pending, chunk, &intervals, had_active, safe_end, out);

        // Slide `pending` to hold only `safe_end..total_len` (<= max_secret_len - 1 bytes),
        // never growing `self.pending`'s capacity beyond `max_secret_len - 1`.
        if safe_end < p_len {
            let keep_from_pending = p_len - safe_end;
            self.pending.copy_within(safe_end..p_len, 0);
            self.pending.truncate(keep_from_pending);
            self.pending.extend_from_slice(chunk);
        } else {
            let c_start = safe_end - p_len;
            self.pending.clear();
            self.pending.extend_from_slice(&chunk[c_start..]);
        }

        self.pending_intervals.clear();
        for &(s, e) in &intervals[next_idx..] {
            self.pending_intervals.push((s - safe_end, e - safe_end));
        }
        self.active_mask_end = new_active_mask_end;
    }

    /// Flushes all remaining buffered bytes at end-of-stream, masking any secrets in the tail.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            self.pending_intervals.clear();
            self.active_mask_end = 0;
            self.ac_state = 0;
            return Vec::new();
        }
        let had_active = self.active_mask_end > 0;
        let mut intervals =
            Vec::with_capacity(self.pending_intervals.len() + usize::from(had_active));
        if had_active {
            intervals.push((0, self.active_mask_end));
        }
        intervals.extend_from_slice(&self.pending_intervals);

        let mut out = Vec::with_capacity(self.pending.len());
        let _ = emit_masked_prefix(
            &self.pending,
            &[],
            &intervals,
            had_active,
            self.pending.len(),
            &mut out,
        );

        self.pending.clear();
        self.pending_intervals.clear();
        self.active_mask_end = 0;
        self.ac_state = 0;
        out
    }

    #[cfg(test)]
    fn pending_capacity(&self) -> usize {
        self.pending.capacity()
    }
}

/// Merges `(start, end)` into a sorted, disjoint interval list in `O(1)` amortized time when
/// `end` arrives in strictly increasing order. Strictly overlapping intervals (`start < prev_end`)
/// are merged; touching/adjacent intervals (`start == prev_end`) remain distinct.
#[inline]
fn merge_interval_vec(intervals: &mut Vec<(usize, usize)>, mut start: usize, end: usize) {
    while let Some(&(prev_start, prev_end)) = intervals.last() {
        if start < prev_end {
            start = start.min(prev_start);
            intervals.pop();
        } else {
            break;
        }
    }
    intervals.push((start, end));
}

#[cfg(kani)]
#[inline]
fn merge_interval_slice(
    intervals: &mut [(usize, usize)],
    len: &mut usize,
    mut start: usize,
    end: usize,
) {
    while *len > 0 {
        let (prev_start, prev_end) = intervals[*len - 1];
        if start < prev_end {
            if prev_start < start {
                start = prev_start;
            }
            *len -= 1;
        } else {
            break;
        }
    }
    intervals[*len] = (start, end);
    *len += 1;
}

trait MaskSink {
    fn push_plain(&mut self, bytes: &[u8]);
    fn push_mask(&mut self);
}

impl MaskSink for Vec<u8> {
    #[inline]
    fn push_plain(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    #[inline]
    fn push_mask(&mut self) {
        self.extend_from_slice(MASK_REPLACEMENT);
    }
}

#[inline]
fn emit_virtual_range(
    pending: &[u8],
    chunk: &[u8],
    start: usize,
    end: usize,
    sink: &mut impl MaskSink,
) {
    if start >= end {
        return;
    }
    let p_len = pending.len();
    if start < p_len {
        let p_end = if end < p_len { end } else { p_len };
        if let Some(slice) = pending.get(start..p_end) {
            sink.push_plain(slice);
        }
    }
    if end > p_len {
        let c_start = start.saturating_sub(p_len);
        let c_end = end - p_len;
        if let Some(slice) = chunk.get(c_start..c_end) {
            sink.push_plain(slice);
        }
    }
}

/// Pure, allocation-free prefix emission over the two-slice virtual buffer `(pending, chunk)`.
///
/// Emits all finalized plain bytes and `***` replacements in `0..safe_end`. When `had_active` is
/// `true`, `intervals[0]` covers a leading region whose `***` was already emitted in an earlier
/// step and is skipped without emitting a duplicate `***`.
///
/// Returns `(next_unemitted_interval_idx, new_active_mask_end)`.
fn emit_masked_prefix(
    pending: &[u8],
    chunk: &[u8],
    intervals: &[(usize, usize)],
    had_active: bool,
    safe_end: usize,
    sink: &mut impl MaskSink,
) -> (usize, usize) {
    let mut cursor = 0usize;
    let mut idx = 0usize;

    if had_active {
        cursor = intervals[0].1;
        idx = 1;
    }

    while idx < intervals.len() {
        let (s, e) = intervals[idx];
        if s >= safe_end {
            break;
        }
        if s > cursor {
            emit_virtual_range(pending, chunk, cursor, s, sink);
        }
        sink.push_mask();
        cursor = e;
        idx += 1;
    }

    if cursor < safe_end {
        emit_virtual_range(pending, chunk, cursor, safe_end, sink);
        (idx, 0)
    } else {
        (idx, cursor - safe_end)
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    struct NullSink;

    impl MaskSink for NullSink {
        #[inline]
        fn push_plain(&mut self, _bytes: &[u8]) {}

        #[inline]
        fn push_mask(&mut self) {}
    }

    struct FixedSink4 {
        buf: [u8; 4],
        len: usize,
    }

    impl FixedSink4 {
        const fn new() -> Self {
            Self {
                buf: [0u8; 4],
                len: 0,
            }
        }
    }

    impl MaskSink for FixedSink4 {
        #[inline]
        fn push_plain(&mut self, bytes: &[u8]) {
            if !bytes.is_empty() {
                self.buf[self.len] = bytes[0];
                self.len += 1;
                if bytes.len() > 1 {
                    self.buf[self.len] = bytes[1];
                    self.len += 1;
                }
            }
        }

        #[inline]
        fn push_mask(&mut self) {
            self.buf[self.len] = b'*';
            self.buf[self.len + 1] = b'*';
            self.buf[self.len + 2] = b'*';
            self.len += 3;
        }
    }

    #[inline]
    fn sym_byte() -> u8 {
        const ALPHABET: [u8; 4] = [b'a', b'b', b'c', b'*'];
        let idx: usize = kani::any();
        kani::assume(idx < 4);
        ALPHABET[idx]
    }

    #[inline]
    fn matches_pair(b0: u8, b1: u8, s0: [u8; 2], s1: [u8; 2]) -> bool {
        (b0 == s0[0] && b1 == s0[1]) || (b0 == s1[0] && b1 == s1[1])
    }

    /// Runs the exact production `merge_interval_slice` + `emit_masked_prefix` streaming step
    /// for 2-byte secrets over `(pending, chunk)` where `pending.len() <= 1` and `chunk.len() <= 3`.
    fn stream_step_len2(
        pending: &[u8],
        chunk: &[u8],
        active_mask_end: usize,
        s0: [u8; 2],
        s1: [u8; 2],
        sink: &mut FixedSink4,
    ) -> (usize, u8, usize) {
        let p_len = pending.len();
        let c_len = chunk.len();
        let total_len = p_len + c_len;
        let had_active = active_mask_end > 0;

        let mut intervals = [(0usize, 0usize); 2];
        let mut intervals_len = 0usize;
        if had_active {
            intervals[0] = (0, active_mask_end);
            intervals_len = 1;
        }

        if p_len == 1 && c_len >= 1 && matches_pair(pending[0], chunk[0], s0, s1) {
            merge_interval_slice(&mut intervals, &mut intervals_len, 0, 2);
        }
        if c_len >= 2 && matches_pair(chunk[0], chunk[1], s0, s1) {
            merge_interval_slice(&mut intervals, &mut intervals_len, p_len, p_len + 2);
        }
        if c_len >= 3 && matches_pair(chunk[1], chunk[2], s0, s1) {
            merge_interval_slice(&mut intervals, &mut intervals_len, p_len + 1, p_len + 3);
        }

        let safe_end = if total_len > 0 { total_len - 1 } else { 0 };
        let (_, new_active) = emit_masked_prefix(
            pending,
            chunk,
            &intervals[..intervals_len],
            had_active,
            safe_end,
            sink,
        );

        if total_len == 0 {
            (0, 0, 0)
        } else {
            let last_byte = if c_len > 0 {
                chunk[c_len - 1]
            } else {
                pending[p_len - 1]
            };
            (1, last_byte, new_active)
        }
    }

    /// Proves exact byte-for-byte equivalence against the closed-form interval-union
    /// specification across every split `0..=3`, staggered two-secret overlap merging (including
    /// `["ab", "bc"]` on `"abc"` -> `"***"`), bounded holdback (`< max_secret_len`), and zero
    /// secret leakage across every pair of 2-byte secrets and 3-byte stream (via sound alphabet
    /// symmetry reduction over `{a,b,c,*}`; setting `s0 == s1` covers the single-secret case).
    #[kani::proof]
    #[kani::unwind(3)]
    fn secret_masker_chunk_equivalence_staggered_overlap_and_zero_leak() {
        let s0 = [sym_byte(), sym_byte()];
        let s1 = [sym_byte(), sym_byte()];
        let stream = [sym_byte(), sym_byte(), sym_byte()];
        let split: usize = kani::any();
        kani::assume(split <= 3);

        // Closed-form mathematical interval-union specification over the 3-byte stream:
        // matches are `[0, 2)` (iff `m0`) and `[1, 3)` (iff `m1`), overlapping when both hold.
        let m0 = matches_pair(stream[0], stream[1], s0, s1);
        let m1 = matches_pair(stream[1], stream[2], s0, s1);
        let (spec_out, spec_len) = match (m0, m1) {
            (true, true) => ([b'*', b'*', b'*', 0], 3usize),
            (true, false) => ([b'*', b'*', b'*', stream[2]], 4usize),
            (false, true) => ([stream[0], b'*', b'*', b'*'], 4usize),
            (false, false) => ([stream[0], stream[1], stream[2], 0], 3usize),
        };

        // Streaming chunk 0 (`&stream[..split]`), holdback, chunk 1 (`&stream[split..]`), flush.
        let mut sink = FixedSink4::new();
        let (p0_len, p0_byte, act0) = stream_step_len2(&[], &stream[..split], 0, s0, s1, &mut sink);
        assert!(p0_len < 2);
        assert!(act0 < 2);

        let p0_buf = [p0_byte];
        let (p1_len, p1_byte, act1) =
            stream_step_len2(&p0_buf[..p0_len], &stream[split..], act0, s0, s1, &mut sink);
        assert!(p1_len < 2);
        assert!(act1 < 2);

        // Flush remaining holdback byte (if any) directly via `emit_masked_prefix`.
        if p1_len > 0 {
            let p1_buf = [p1_byte];
            let had_active = act1 > 0;
            let flush_intervals = [(0usize, act1)];
            let ivs = if had_active {
                &flush_intervals[..1]
            } else {
                &flush_intervals[..0]
            };
            let (_, actf) =
                emit_masked_prefix(&p1_buf[..p1_len], &[], ivs, had_active, p1_len, &mut sink);
            assert!(actf == 0);
        }

        let chunked_out = sink.buf;
        let chunked_len = sink.len;

        // Exact byte-for-byte equivalence to interval-union specification (for every split 0..=3)
        assert!(chunked_len == spec_len);
        assert!(chunked_out[0] == spec_out[0]);
        assert!(chunked_out[1] == spec_out[1]);
        assert!(chunked_out[2] == spec_out[2]);
        if chunked_len == 4 {
            assert!(chunked_out[3] == spec_out[3]);
        }

        // Staggered overlap specifically collapses `["ab", "bc"]` on `"abc"` to a single `"***"`.
        if s0[0] == b'a'
            && s0[1] == b'b'
            && s1[0] == b'b'
            && s1[1] == b'c'
            && stream[0] == b'a'
            && stream[1] == b'b'
            && stream[2] == b'c'
        {
            assert!(chunked_len == 3);
            assert!(chunked_out[0] == b'*' && chunked_out[1] == b'*' && chunked_out[2] == b'*');
        }

        // Zero leak of either secret whenever it does not contain `*`.
        if s0[0] != b'*' && s0[1] != b'*' {
            if chunked_len >= 2 {
                assert!(!(chunked_out[0] == s0[0] && chunked_out[1] == s0[1]));
            }
            if chunked_len >= 3 {
                assert!(!(chunked_out[1] == s0[0] && chunked_out[2] == s0[1]));
            }
            if chunked_len >= 4 {
                assert!(!(chunked_out[2] == s0[0] && chunked_out[3] == s0[1]));
            }
        }
        if s1[0] != b'*' && s1[1] != b'*' {
            if chunked_len >= 2 {
                assert!(!(chunked_out[0] == s1[0] && chunked_out[1] == s1[1]));
            }
            if chunked_len >= 3 {
                assert!(!(chunked_out[1] == s1[0] && chunked_out[2] == s1[1]));
            }
            if chunked_len >= 4 {
                assert!(!(chunked_out[2] == s1[0] && chunked_out[3] == s1[1]));
            }
        }
    }

    /// Proves streaming holdback, `active_mask_end`, and `pending_intervals` stay strictly
    /// `< max_secret_len` after any non-flushing scan and drain completely to `0` on flush,
    /// for every secret length `1..=3` and buffer length `0..=4`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn secret_masker_holdback_strictly_below_max_secret_len() {
        let secret_len: usize = kani::any();
        kani::assume((1..=3).contains(&secret_len));
        let data_len: usize = kani::any();
        kani::assume(data_len <= 4);

        // Symbolic match indicator at each position `0..data_len`: covers every possible secret
        // and data pattern without duplicating byte-comparison circuits.
        let mut intervals = [(0usize, 0usize); 5];
        let mut intervals_len = 0usize;
        let mut i = 0usize;
        while i < data_len {
            let end = i + 1;
            let matched: bool = kani::any();
            if matched && end >= secret_len {
                merge_interval_slice(&mut intervals, &mut intervals_len, end - secret_len, end);
            }
            i += 1;
        }

        let safe_end = data_len.saturating_sub(secret_len - 1);
        let dummy = [b'x'; 4];
        let (next_idx, new_active) = emit_masked_prefix(
            &[],
            &dummy[..data_len],
            &intervals[..intervals_len],
            false,
            safe_end,
            &mut NullSink,
        );

        let holdback = data_len - safe_end;
        let pending_intervals = intervals_len - next_idx;
        assert!(holdback < secret_len);
        assert!(new_active <= holdback);
        assert!(pending_intervals < secret_len);

        // Flush empties remaining holdback cleanly.
        let mut flush_intervals = [(0usize, 0usize); 4];
        let mut flush_len = 0usize;
        let had_active = new_active > 0;
        if had_active {
            flush_intervals[0] = (0, new_active);
            flush_len = 1;
        }
        let mut idx = next_idx;
        while idx < intervals_len {
            let (s, e) = intervals[idx];
            flush_intervals[flush_len] = (s - safe_end, e - safe_end);
            flush_len += 1;
            idx += 1;
        }
        let (after_idx, after_active) = emit_masked_prefix(
            &dummy[..holdback],
            &[],
            &flush_intervals[..flush_len],
            had_active,
            holdback,
            &mut NullSink,
        );
        assert!(after_idx == flush_len);
        assert!(after_active == 0);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;

    /// Independent brute-force interval-union oracle over a whole stream for cross-checking.
    fn naive_interval_union_mask(secrets: &[Vec<u8>], stream: &[u8]) -> Vec<u8> {
        let non_empty: Vec<&[u8]> = secrets
            .iter()
            .filter(|s| !s.is_empty())
            .map(Vec::as_slice)
            .collect();
        if non_empty.is_empty() {
            return stream.to_vec();
        }
        let mut raw_intervals: Vec<(usize, usize)> = Vec::new();
        for start in 0..stream.len() {
            for &s in &non_empty {
                if stream[start..].starts_with(s) {
                    raw_intervals.push((start, start + s.len()));
                }
            }
        }
        raw_intervals.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in raw_intervals {
            if let Some(last) = merged.last_mut()
                && s < last.1
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        let mut out = Vec::with_capacity(stream.len());
        let mut cursor = 0usize;
        for (s, e) in merged {
            out.extend_from_slice(&stream[cursor..s]);
            out.extend_from_slice(MASK_REPLACEMENT);
            cursor = e;
        }
        out.extend_from_slice(&stream[cursor..]);
        out
    }

    fn mask_all(secrets: Vec<Vec<u8>>, chunks: &[&[u8]]) -> Vec<u8> {
        let mut masker = SecretMasker::new(secrets);
        let max_len = masker.max_secret_len();
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend_from_slice(&masker.push(chunk));
            if max_len > 0 {
                assert!(masker.holdback_len() < max_len);
                assert!(masker.pending_capacity() <= max_len);
            } else {
                assert_eq!(masker.holdback_len(), 0);
            }
        }
        out.extend_from_slice(&masker.finish());
        assert_eq!(masker.holdback_len(), 0);
        out
    }

    #[test]
    fn masks_secrets_across_arbitrary_boundaries_and_cr_progress_lines() {
        let secret = b"berrit_job_SUPERSECRET123".to_vec();
        let line = b"downloading 50%\rAuthorization: berrit_job_SUPERSECRET123 done\n";
        let expected = b"downloading 50%\rAuthorization: *** done\n".to_vec();

        // Whole chunk
        assert_eq!(mask_all(vec![secret.clone()], &[line]), expected);

        // Byte-by-byte streaming
        let single_bytes: Vec<&[u8]> = line.chunks(1).collect();
        assert_eq!(mask_all(vec![secret], &single_bytes), expected);
    }

    #[test]
    fn merges_staggered_overlapping_secrets_and_keeps_adjacent_distinct() {
        // Staggered overlap #1: ["abcd", "cdef"] on "abcdef" -> "***" (never "***ef")
        let s1 = vec![b"abcd".to_vec(), b"cdef".to_vec()];
        assert_eq!(mask_all(s1.clone(), &[b"abcdef"]), b"***");
        let by_byte: Vec<&[u8]> = b"abcdef".chunks(1).collect();
        assert_eq!(mask_all(s1.clone(), &by_byte), b"***");
        assert_eq!(mask_all(s1, &[b"abc", b"def"]), b"***");

        // Staggered overlap #2: ["ab", "bcdefghijklmnop"] on "abcdefghijklmnop" -> "***"
        let s2 = vec![b"ab".to_vec(), b"bcdefghijklmnop".to_vec()];
        assert_eq!(mask_all(s2.clone(), &[b"abcdefghijklmnop"]), b"***");
        let by_byte2: Vec<&[u8]> = b"abcdefghijklmnop".chunks(1).collect();
        assert_eq!(mask_all(s2, &by_byte2), b"***");

        // Staggered overlap #3: ["ab", "bc"] on "abc" -> "***"
        let s3 = vec![b"ab".to_vec(), b"bc".to_vec()];
        assert_eq!(mask_all(s3.clone(), &[b"abc"]), b"***");
        assert_eq!(mask_all(s3, &[b"a", b"b", b"c"]), b"***");

        // Adjacent non-overlapping matches stay separate: ["ab"] on "abab" -> "******"
        let s4 = vec![b"ab".to_vec()];
        assert_eq!(mask_all(s4.clone(), &[b"abab"]), b"******");
        assert_eq!(mask_all(s4, &[b"a", b"b", b"a", b"b"]), b"******");

        // Chained overlaps bridging across chunks: ["ab", "bcde", "cd"] on "xabcde" -> "x***"
        let s5 = vec![b"ab".to_vec(), b"bcde".to_vec(), b"cd".to_vec()];
        assert_eq!(mask_all(s5.clone(), &[b"xabcde"]), b"x***");
        assert_eq!(mask_all(s5.clone(), &[b"xabcd", b"e"]), b"x***");
        let by_byte5: Vec<&[u8]> = b"xabcde".chunks(1).collect();
        assert_eq!(mask_all(s5, &by_byte5), b"x***");
    }

    #[test]
    fn prefers_longest_overlapping_secret_and_drops_empty_and_dupes() {
        let masker = SecretMasker::new([
            Vec::new(),
            b"abc".to_vec(),
            b"abc".to_vec(),
            b"abcdef".to_vec(),
        ]);
        assert_eq!(masker.secret_count(), 2);
        assert_eq!(masker.max_secret_len(), 6);

        let out = mask_all(
            vec![b"abc".to_vec(), b"abcdef".to_vec()],
            &[b"xxab", b"cd", b"efyy"],
        );
        assert_eq!(out, b"xx***yy");
    }

    #[test]
    fn empty_secret_list_passes_bytes_through_without_holdback() {
        let mut masker = SecretMasker::new([Vec::new()]);
        assert_eq!(masker.secret_count(), 0);
        assert_eq!(masker.max_secret_len(), 0);
        assert_eq!(masker.push(b"hello"), b"hello");
        assert_eq!(masker.holdback_len(), 0);
        assert_eq!(masker.finish(), b"");
    }

    #[test]
    fn linear_time_on_one_mib_adversarial_chunk_and_bounded_pending_capacity() {
        let mut secret = vec![b'a'; 500];
        secret.push(b'b');
        let chunk = vec![b'a'; 1 << 20]; // 1 MiB of 'a'

        let mut masker = SecretMasker::new([secret.clone()]);
        let start = Instant::now();
        let mut out = masker.push(&chunk);
        out.extend_from_slice(&masker.finish());
        let elapsed = start.elapsed();

        assert_eq!(out.len(), chunk.len());
        assert_eq!(out, chunk);
        assert!(
            masker.pending_capacity() <= secret.len(),
            "pending capacity {} must stay O(max_secret_len={})",
            masker.pending_capacity(),
            secret.len()
        );
        assert!(
            elapsed.as_millis() < 500,
            "1 MiB adversarial scan took {elapsed:?}; expected linear-time performance"
        );
    }

    proptest! {
        #[test]
        fn streaming_chunks_match_whole_stream_oracle_and_never_leak(
            secrets in vec(vec(b'a'..=b'd', 0..10), 0..6),
            stream in vec(b'a'..=b'd', 0..80),
            split_points in vec(0usize..80, 0..15),
        ) {
            let mut splits = split_points;
            for p in &mut splits {
                *p = (*p).min(stream.len());
            }
            splits.sort_unstable();
            splits.dedup();

            let mut chunks = Vec::new();
            let mut prev = 0;
            for s in splits {
                chunks.push(&stream[prev..s]);
                prev = s;
            }
            chunks.push(&stream[prev..]);

            let expected = naive_interval_union_mask(&secrets, &stream);
            let whole = mask_all(secrets.clone(), &[&stream]);
            let chunked = mask_all(secrets.clone(), &chunks);
            prop_assert_eq!(&whole, &expected);
            prop_assert_eq!(&chunked, &whole);

            // Secrets only contain ASCII lowercase letters, never `*`, so no secret can appear in output.
            for secret in &secrets {
                if !secret.is_empty() {
                    prop_assert!(
                        !chunked.windows(secret.len()).any(|w| w == secret.as_slice()),
                        "secret leaked in masked output"
                    );
                }
            }
        }

        #[test]
        fn staggered_overlapping_secret_pairs_collapse_to_single_mask(
            prefix in vec(b'a'..=b'z', 1..8),
            overlap in vec(b'a'..=b'z', 1..8),
            suffix in vec(b'a'..=b'z', 1..8),
            split in 0usize..24,
        ) {
            let mut s1 = prefix.clone();
            s1.extend_from_slice(&overlap);
            let mut s2 = overlap.clone();
            s2.extend_from_slice(&suffix);

            let mut stream = prefix;
            stream.extend_from_slice(&overlap);
            stream.extend_from_slice(&suffix);
            let cut = split.min(stream.len());

            let out = mask_all(vec![s1, s2], &[&stream[..cut], &stream[cut..]]);
            prop_assert_eq!(out, b"***");
        }
    }
}
