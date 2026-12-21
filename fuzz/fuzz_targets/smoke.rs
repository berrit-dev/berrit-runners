//! Smoke fuzz target exercising `berrit-runner-core`.
#![no_main]

use arbitrary::Arbitrary;
use berrit_runner_core::{
    MAX_BACKOFF_SECS, MAX_RUNNER_NAME_LEN, MIN_BACKOFF_SECS, RunnerName, retry_backoff_secs,
};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct SmokeInput {
    name: String,
    attempt_a: u32,
    attempt_b: u32,
}

fuzz_target!(|input: SmokeInput| {
    let trimmed = input.name.trim();
    let expected_valid = (1..=MAX_RUNNER_NAME_LEN).contains(&trimmed.chars().count())
        && !trimmed.chars().any(char::is_control);

    match input.name.parse::<RunnerName>() {
        Ok(parsed) => {
            assert!(expected_valid);
            assert_eq!(parsed.as_str(), trimmed);
            let rendered = parsed.to_string();
            assert_eq!(rendered.parse::<RunnerName>().ok(), Some(parsed));
        }
        Err(_) => {
            assert!(!expected_valid);
        }
    }

    let (fewer, more) = if input.attempt_a <= input.attempt_b {
        (input.attempt_a, input.attempt_b)
    } else {
        (input.attempt_b, input.attempt_a)
    };
    let low = retry_backoff_secs(fewer);
    let high = retry_backoff_secs(more);
    assert!((MIN_BACKOFF_SECS..=MAX_BACKOFF_SECS).contains(&low));
    assert!((MIN_BACKOFF_SECS..=MAX_BACKOFF_SECS).contains(&high));
    assert!(low <= high);
});
