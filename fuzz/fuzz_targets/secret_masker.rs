//! Fuzz target for `berrit_runner_core::mask::SecretMasker`.
#![no_main]

use arbitrary::Arbitrary;
use berrit_runner_core::mask::{MASK_REPLACEMENT, SecretMasker};
use libfuzzer_sys::fuzz_target;

fn naive_interval_union(secrets: &[Vec<u8>], stream: &[u8]) -> Vec<u8> {
    let non_empty: Vec<&[u8]> = secrets
        .iter()
        .filter(|s| !s.is_empty())
        .map(Vec::as_slice)
        .collect();
    if non_empty.is_empty() {
        return stream.to_vec();
    }
    let mut intervals: Vec<(usize, usize)> = Vec::new();
    for start in 0..stream.len() {
        for &s in &non_empty {
            if stream[start..].starts_with(s) {
                intervals.push((start, start + s.len()));
            }
        }
    }
    intervals.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in intervals {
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

#[derive(Debug, Arbitrary)]
struct MaskFuzzInput {
    secrets: Vec<Vec<u8>>,
    stream: Vec<u8>,
    splits: Vec<u8>,
}

fuzz_target!(|input: MaskFuzzInput| {
    // Bound secret count and lengths so libFuzzer stays high-throughput.
    let secrets: Vec<Vec<u8>> = input
        .secrets
        .into_iter()
        .take(8)
        .map(|mut s| {
            s.truncate(64);
            s
        })
        .collect();

    // Whole-stream baseline
    let mut whole_masker = SecretMasker::new(secrets.clone());
    let mut whole = whole_masker.push(&input.stream);
    if whole_masker.max_secret_len() > 0 {
        assert!(whole_masker.holdback_len() < whole_masker.max_secret_len());
    } else {
        assert_eq!(whole_masker.holdback_len(), 0);
    }
    whole.extend_from_slice(&whole_masker.finish());
    assert_eq!(whole_masker.holdback_len(), 0);

    // Chunked streaming with arbitrary cut points
    let mut cut_points: Vec<usize> = input
        .splits
        .iter()
        .map(|&b| usize::from(b).min(input.stream.len()))
        .collect();
    cut_points.sort_unstable();
    cut_points.dedup();

    let mut chunked_masker = SecretMasker::new(secrets.clone());
    let mut chunked = Vec::new();
    let mut prev = 0;
    for cut in cut_points {
        chunked.extend_from_slice(&chunked_masker.push(&input.stream[prev..cut]));
        if chunked_masker.max_secret_len() > 0 {
            assert!(chunked_masker.holdback_len() < chunked_masker.max_secret_len());
        } else {
            assert_eq!(chunked_masker.holdback_len(), 0);
        }
        prev = cut;
    }
    chunked.extend_from_slice(&chunked_masker.push(&input.stream[prev..]));
    if chunked_masker.max_secret_len() > 0 {
        assert!(chunked_masker.holdback_len() < chunked_masker.max_secret_len());
    }
    chunked.extend_from_slice(&chunked_masker.finish());
    assert_eq!(chunked_masker.holdback_len(), 0);

    // Exact byte-for-byte chunk invariance and interval-union oracle equivalence
    assert_eq!(chunked, whole);
    if input.stream.len() <= 256 {
        assert_eq!(whole, naive_interval_union(&secrets, &input.stream));
    }

    // No non-`*`-containing secret may appear anywhere in the masked output.
    for secret in &secrets {
        if !secret.is_empty() && !secret.contains(&b'*') {
            assert!(
                !chunked
                    .windows(secret.len())
                    .any(|w| w == secret.as_slice()),
                "secret leaked in masked output"
            );
        }
    }
});
