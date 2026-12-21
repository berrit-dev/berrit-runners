//! Pure core types and deterministic domain logic for Berrit CI runners (strictly zero-IO).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod cache;
pub mod crypto;
pub mod execution;
pub mod mask;
pub mod protocol;
pub mod state;

pub use zeroize::Zeroizing;

pub use crate::protocol::{
    DEFAULT_HEARTBEAT_SECS, MAX_ERROR_SUMMARY_BYTES, MAX_LOG_CHUNK_BYTES, MAX_POLL_TIMEOUT_SECS,
    MAX_RUNNER_NAME_LEN, MIN_LOG_INTERVAL_SECS, ParseRunnerNameError, RunnerName,
};

/// Wrapper that zeroizes sensitive memory on drop via [`zeroize::Zeroizing`] on all normal builds,
/// while avoiding `zeroize`'s x86 `asm!("")` fence under `#[cfg(kani)]` (unsupported by CBMC).
#[cfg(not(kani))]
pub(crate) type Zeroized<T> = zeroize::Zeroizing<T>;

#[cfg(kani)]
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Zeroized<T>(T);

#[cfg(kani)]
impl<T> Zeroized<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(value)
    }
}

#[cfg(kani)]
impl<T> std::ops::Deref for Zeroized<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(kani)]
impl<T> std::ops::DerefMut for Zeroized<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(kani)]
impl AsRef<[u8]> for Zeroized<Vec<u8>> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Minimum retry backoff delay in seconds.
pub const MIN_BACKOFF_SECS: u32 = 1;

/// Maximum retry backoff delay in seconds (5 minutes).
pub const MAX_BACKOFF_SECS: u32 = 300;

/// Computes a bounded exponential retry backoff in seconds for zero-based `attempt`.
///
/// The returned delay starts at [`MIN_BACKOFF_SECS`], doubles on each attempt,
/// never overflows, and is capped at [`MAX_BACKOFF_SECS`].
#[must_use]
pub const fn retry_backoff_secs(attempt: u32) -> u32 {
    if attempt >= 31 {
        return MAX_BACKOFF_SECS;
    }
    let factor = 1_u32 << attempt;
    let delay = MIN_BACKOFF_SECS.saturating_mul(factor);
    if delay > MAX_BACKOFF_SECS {
        MAX_BACKOFF_SECS
    } else {
        delay
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every pair of attempt counts `fewer <= more`, backoff is monotone and
    /// stays strictly within `[MIN_BACKOFF_SECS, MAX_BACKOFF_SECS]`.
    #[kani::proof]
    fn retry_backoff_is_monotone_and_bounded() {
        let fewer: u32 = kani::any();
        let more: u32 = kani::any();
        kani::assume(fewer <= more);

        let a = retry_backoff_secs(fewer);
        let b = retry_backoff_secs(more);

        assert!(a >= MIN_BACKOFF_SECS);
        assert!(b <= MAX_BACKOFF_SECS);
        assert!(a <= b);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn runner_name_trims_and_validates_unicode_char_count() {
        let trimmed: RunnerName = "  venus-01 \n ".parse().unwrap();
        assert_eq!(trimmed.as_str(), "venus-01");

        let with_spaces: RunnerName = "venus runner 1".parse().unwrap();
        assert_eq!(with_spaces.as_str(), "venus runner 1");

        let unicode_max = "é".repeat(MAX_RUNNER_NAME_LEN);
        assert!(unicode_max.len() > MAX_RUNNER_NAME_LEN);
        let parsed: RunnerName = unicode_max.parse().unwrap();
        assert_eq!(parsed.as_str(), unicode_max);
    }

    #[test]
    fn runner_name_rejects_empty_control_chars_and_overlong() {
        assert!("".parse::<RunnerName>().is_err());
        assert!("   \t\n ".parse::<RunnerName>().is_err());
        assert!("bad\nname".parse::<RunnerName>().is_err());
        assert!("bad\tname".parse::<RunnerName>().is_err());
        assert!("bad\0name".parse::<RunnerName>().is_err());
        assert!(
            "a".repeat(MAX_RUNNER_NAME_LEN + 1)
                .parse::<RunnerName>()
                .is_err()
        );
        assert!(
            "é".repeat(MAX_RUNNER_NAME_LEN + 1)
                .parse::<RunnerName>()
                .is_err()
        );
    }

    #[test]
    fn retry_backoff_matches_expected_schedule() {
        assert_eq!(retry_backoff_secs(0), 1);
        assert_eq!(retry_backoff_secs(1), 2);
        assert_eq!(retry_backoff_secs(8), 256);
        assert_eq!(retry_backoff_secs(9), MAX_BACKOFF_SECS);
        assert_eq!(retry_backoff_secs(u32::MAX), MAX_BACKOFF_SECS);
    }

    proptest! {
        #[test]
        fn runner_name_round_trips_valid_unicode_with_padding(
            lead in "[ \t\n]{0,4}",
            body in "[^\\p{C}\\s][^\\p{C}]{0,98}[^\\p{C}\\s]|[^\\p{C}\\s]",
            trail in "[ \t\n]{0,4}",
        ) {
            let raw = format!("{lead}{body}{trail}");
            let parsed: RunnerName = raw.parse().unwrap();
            prop_assert_eq!(parsed.as_str(), body.as_str());
            let reparsed: RunnerName = parsed.to_string().parse().unwrap();
            prop_assert_eq!(reparsed, parsed);
        }

        #[test]
        fn retry_backoff_is_monotone(a in any::<u32>(), b in any::<u32>()) {
            let (fewer, more) = if a <= b { (a, b) } else { (b, a) };
            let low = retry_backoff_secs(fewer);
            let high = retry_backoff_secs(more);
            prop_assert!(low >= MIN_BACKOFF_SECS);
            prop_assert!(high <= MAX_BACKOFF_SECS);
            prop_assert!(low <= high);
        }
    }
}
