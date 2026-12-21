//! Fuzz target for `berrit_runner_core::protocol` JSON DTOs and validated identifiers.
#![no_main]

use arbitrary::Arbitrary;
use berrit_runner_core::protocol::{
    CacheScope, CommitId, ErrorEnvelope, ErrorSummary, GitObjectFormat, Holder, Job, JobReport,
    JobStateResponse, Keep, Label, MAX_ERROR_SUMMARY_BYTES, MAX_LOG_CHUNK_BYTES,
    MAX_POLL_TIMEOUT_SECS, NextResponse, Registered, Registration, RepoPath, RunnerName, ServerUrl,
    SessionNonce, SessionToken, Timestamp,
};
use libfuzzer_sys::fuzz_target;
use uuid::Uuid;

#[derive(Debug, Arbitrary)]
struct ProtocolFuzzInput {
    json_bytes: Vec<u8>,
    text: String,
    uuid_bits: u128,
    timeout: Option<u64>,
}

fuzz_target!(|input: ProtocolFuzzInput| {
    // 1. JSON DTO deserialization & round-trip consistency on accepted payloads.
    if let Ok(job) = serde_json::from_slice::<Job>(&input.json_bytes) {
        let re = serde_json::to_vec(&job).expect("Job must serialize");
        let back: Job = serde_json::from_slice(&re).expect("Job must round-trip");
        assert_eq!(back, job);
    }
    if let Ok(next) = serde_json::from_slice::<NextResponse>(&input.json_bytes) {
        let re = serde_json::to_vec(&next).expect("NextResponse must serialize");
        let back: NextResponse = serde_json::from_slice(&re).expect("NextResponse must round-trip");
        assert_eq!(back, next);
    }
    if let Ok(report) = serde_json::from_slice::<JobReport>(&input.json_bytes) {
        if let Some(log) = report.log() {
            assert!(log.len() <= MAX_LOG_CHUNK_BYTES);
        }
        let re = serde_json::to_vec(&report).expect("JobReport must serialize");
        let back: JobReport = serde_json::from_slice(&re).expect("JobReport must round-trip");
        assert_eq!(back, report);
    }
    let _ = serde_json::from_slice::<Keep>(&input.json_bytes);
    let _ = serde_json::from_slice::<JobStateResponse>(&input.json_bytes);
    let _ = serde_json::from_slice::<SessionNonce>(&input.json_bytes);
    if let Ok(tok) = serde_json::from_slice::<SessionToken>(&input.json_bytes) {
        let dbg = format!("{tok:?}");
        assert!(dbg.contains("[REDACTED]"));
    }
    if let Ok(reg) = serde_json::from_slice::<Registration>(&input.json_bytes) {
        let _ = reg.validate();
    }
    let _ = serde_json::from_slice::<Registered>(&input.json_bytes);
    let _ = serde_json::from_slice::<ErrorEnvelope>(&input.json_bytes);

    // 2. Validated string newtype parsers & invariants.
    if let Ok(name) = input.text.parse::<RunnerName>() {
        assert_eq!(name.to_string().parse::<RunnerName>(), Ok(name));
    }
    if let Ok(label) = input.text.parse::<Label>() {
        assert_eq!(label.to_string().parse::<Label>(), Ok(label));
    }
    if let Ok(commit) = input.text.parse::<CommitId>() {
        let expected_len = match commit.object_format() {
            GitObjectFormat::Sha1 => 40,
            GitObjectFormat::Sha256 => 64,
        };
        assert_eq!(commit.as_str().len(), expected_len);
        assert_eq!(commit.to_string().parse::<CommitId>(), Ok(commit));
    }
    if let Ok(path) = input.text.parse::<RepoPath>() {
        assert!(!path.as_str().is_empty());
        assert!(!path.as_str().chars().any(char::is_control));
        assert!(path.segments().all(|seg| !matches!(seg, "" | "." | "..")));
    }
    if let Ok(scope) = input.text.parse::<CacheScope>() {
        assert_eq!(format!("{}/{}", scope.org(), scope.repo()), scope.as_str());
    }
    if let Ok(url) = input.text.parse::<ServerUrl>() {
        assert!(!url.as_str().ends_with('/'));
        let id = Uuid::from_u128(input.uuid_bits);
        let next_url = url.next_job_url(id, input.timeout);
        if let Some(t) = input.timeout {
            let clamped = t.min(MAX_POLL_TIMEOUT_SECS);
            assert!(next_url.ends_with(&format!("?timeout={clamped}")));
        }
        let _ = url.session_url(Holder::Runner, id);
        let _ = url.register_runner_url(&input.text);
    }
    if let Ok(summary) = input.text.parse::<ErrorSummary>() {
        assert!(summary.as_str().len() <= MAX_ERROR_SUMMARY_BYTES);
        assert!(!summary.as_str().trim().is_empty());
    }
    let lossy = ErrorSummary::from_lossy(&input.text);
    assert!(lossy.as_str().len() <= MAX_ERROR_SUMMARY_BYTES);
    assert!(lossy.as_str().parse::<ErrorSummary>().is_ok());

    if let Ok(ts) = input.text.parse::<Timestamp>() {
        assert!((Timestamp::MIN_UNIX_SECS..=Timestamp::MAX_UNIX_SECS).contains(&ts.unix_secs()));
        let rendered = ts.to_string();
        assert_eq!(rendered.parse::<Timestamp>(), Ok(ts));
    }
});
