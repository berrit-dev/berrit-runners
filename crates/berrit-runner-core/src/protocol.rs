//! Wire protocol types, validated identifiers, and endpoint URL builders for Berrit CI runners.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::Zeroized;

/// Maximum long-poll wait duration accepted by `POST /runners/{id}/next?timeout=...`.
pub const MAX_POLL_TIMEOUT_SECS: u64 = 25;

/// Maximum size of one log chunk posted to `POST /jobs/{id}/log` or `JobReport.log` (1 MiB).
pub const MAX_LOG_CHUNK_BYTES: usize = 1 << 20;

/// Minimum interval between consecutive `POST /jobs/{id}/log` calls for one job.
pub const MIN_LOG_INTERVAL_SECS: u64 = 1;

/// Maximum UTF-8 byte length of an [`ErrorSummary`] reported in `POST /jobs/{id}/result` (4 KiB).
pub const MAX_ERROR_SUMMARY_BYTES: usize = 4096;

/// Default runner heartbeat interval in seconds (well below Berrit's 30 s target and 120 s silent window).
pub const DEFAULT_HEARTBEAT_SECS: u64 = 15;

/// Maximum length of a [`RunnerName`], in Unicode scalar values (matching `berrit-core`).
pub const MAX_RUNNER_NAME_LEN: usize = 100;

/// Maximum length of a [`Label`], in ASCII bytes (matching `berrit-core`).
pub const MAX_LABEL_LEN: usize = 64;

/// Maximum number of labels carried by a runner (matching `berrit-core`).
pub const MAX_LABELS: usize = 20;

/// Minimum concurrent job capacity of a runner.
pub const MIN_CAPACITY: u8 = 1;

/// Maximum concurrent job capacity of a runner (matching `berrit-core`).
pub const MAX_CAPACITY: u8 = 100;

/// Maximum length of an organisation or repository slug (matching `berrit-core`).
pub const MAX_SLUG_LEN: usize = 63;

/// Error returned when parsing a [`RunnerName`] fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "invalid runner name {input:?}: expected 1..={MAX_RUNNER_NAME_LEN} characters once trimmed with no control characters"
)]
pub struct ParseRunnerNameError {
    input: String,
}

/// Errors produced when validating runner protocol types and wire payloads.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error(transparent)]
    RunnerName(#[from] ParseRunnerNameError),
    #[error(
        "invalid label {input:?}: expected 1..={MAX_LABEL_LEN} ASCII letters, digits, or ._-:/+="
    )]
    InvalidLabel { input: String },
    #[error("too many labels ({count}): at most {MAX_LABELS} allowed")]
    TooManyLabels { count: usize },
    #[error("invalid capacity {value}: expected {MIN_CAPACITY}..={MAX_CAPACITY}")]
    InvalidCapacity { value: u8 },
    #[error("invalid capacity {input:?}: expected an integer in {MIN_CAPACITY}..={MAX_CAPACITY}")]
    InvalidCapacityString { input: String },
    #[error("invalid commit id {input:?}: expected 40 (SHA-1) or 64 (SHA-256) hex digits")]
    InvalidCommitId { input: String },
    #[error(
        "invalid repo path {input:?}: expected a relative `/`-separated path with no empty, `.`, `..`, or control character"
    )]
    InvalidRepoPath { input: String },
    #[error(
        "invalid slug {input:?}: expected 1..={MAX_SLUG_LEN} of a-z, 0-9, -, not starting with -"
    )]
    InvalidSlug { input: String },
    #[error("invalid cache scope {input:?}: expected `<org>/<repo>` of valid slugs")]
    InvalidCacheScope { input: String },
    #[error("invalid server URL {input:?}: {reason}")]
    InvalidServerUrl { input: String, reason: &'static str },
    #[error(
        "invalid error summary: must be non-blank, at most {MAX_ERROR_SUMMARY_BYTES} UTF-8 bytes, with no control characters except \\n, \\r, \\t"
    )]
    InvalidErrorSummary,
    #[error("invalid RFC 3339 timestamp {input:?}")]
    InvalidTimestamp { input: String },
    #[error("timestamp out of RFC 3339 range (unix_secs={unix_secs}, nanos={nanos})")]
    TimestampOutOfRange { unix_secs: i64, nanos: u32 },
    #[error("log chunk exceeds {MAX_LOG_CHUNK_BYTES} bytes ({len} bytes)")]
    LogChunkTooLarge { len: usize },
    #[error("job report must contain exactly one of `exit` or `error`")]
    InvalidJobReport,
    #[error("an ephemeral runner runs one job: capacity must be 1 (got {capacity})")]
    EphemeralCapacityInvalid { capacity: u8 },
}

/// Who holds a hybrid keypair and earns a session with it (`berrit-core::runners::keys::Holder`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Holder {
    Runner,
    Operator,
    Manager,
}

impl Holder {
    /// All holder variants.
    pub const ALL: [Self; 3] = [Self::Runner, Self::Operator, Self::Manager];

    /// The holder word used inside the signed session message `berrit <holder> <id> <nonce>`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runner => "runner",
            Self::Operator => "operator",
            Self::Manager => "manager",
        }
    }

    /// The API route segment under `/api/v1/` for this holder's session endpoint.
    #[must_use]
    pub const fn route_segment(self) -> &'static str {
        match self {
            Self::Runner => "runners",
            Self::Operator => "operators",
            Self::Manager => "release-managers",
        }
    }
}

impl fmt::Display for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A validated runner name: 1 to 100 Unicode characters once trimmed, with no control characters.
///
/// Matches `berrit-core::runners::RunnerName`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunnerName(String);

impl RunnerName {
    /// Returns the validated, trimmed runner name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RunnerName {
    type Err = ParseRunnerNameError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let s = raw.trim();
        let valid = (1..=MAX_RUNNER_NAME_LEN).contains(&s.chars().count())
            && !s.chars().any(char::is_control);
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseRunnerNameError {
                input: raw.to_owned(),
            })
        }
    }
}

impl fmt::Display for RunnerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RunnerName {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RunnerName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// A runner or job label, such as `nixos` or `x86_64-linux`.
///
/// Matches `berrit-core::runners::Label`: 1..=64 ASCII bytes from letters, digits, and `._-:/+=`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(String);

impl Label {
    /// Returns the validated label string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Label {
    type Err = ProtocolError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let valid = (1..=MAX_LABEL_LEN).contains(&raw.len())
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:/+=".contains(&b));
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(ProtocolError::InvalidLabel {
                input: raw.to_owned(),
            })
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Label {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Label {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// A validated set of at most [`MAX_LABELS`] runner labels.
///
/// Matches `berrit-core::runners::Labels`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "BTreeSet<Label>", into = "BTreeSet<Label>")]
pub struct Labels(BTreeSet<Label>);

impl Labels {
    /// Creates an empty label set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(BTreeSet::new())
    }

    /// Constructs a validated label set from a `BTreeSet`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::TooManyLabels`] when more than [`MAX_LABELS`] labels are provided.
    pub fn new(labels: BTreeSet<Label>) -> Result<Self, ProtocolError> {
        Self::try_from(labels)
    }

    /// Returns the underlying ordered set of labels.
    #[must_use]
    pub fn as_set(&self) -> &BTreeSet<Label> {
        &self.0
    }

    /// Returns `true` when no labels are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the number of labels.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Iterates over labels in lexicographical order.
    pub fn iter(&self) -> std::collections::btree_set::Iter<'_, Label> {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a Labels {
    type Item = &'a Label;
    type IntoIter = std::collections::btree_set::Iter<'a, Label>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl TryFrom<BTreeSet<Label>> for Labels {
    type Error = ProtocolError;

    fn try_from(labels: BTreeSet<Label>) -> Result<Self, Self::Error> {
        if labels.len() <= MAX_LABELS {
            Ok(Self(labels))
        } else {
            Err(ProtocolError::TooManyLabels {
                count: labels.len(),
            })
        }
    }
}

impl From<Labels> for BTreeSet<Label> {
    fn from(labels: Labels) -> Self {
        labels.0
    }
}

/// Concurrent job capacity of a runner (`1..=100`), matching `berrit-core::runners::Capacity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Capacity(u8);

impl Capacity {
    /// Capacity of 1 concurrent job (required for ephemeral runners).
    pub const ONE: Self = Self(1);

    /// Constructs a validated capacity in `1..=100`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidCapacity`] if `value` is `0` or greater than `100`.
    pub const fn new(value: u8) -> Result<Self, ProtocolError> {
        if value >= MIN_CAPACITY && value <= MAX_CAPACITY {
            Ok(Self(value))
        } else {
            Err(ProtocolError::InvalidCapacity { value })
        }
    }

    /// Returns the numeric capacity (`1..=100`).
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Returns the capacity as `usize`.
    #[must_use]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

impl TryFrom<u8> for Capacity {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Capacity> for u8 {
    fn from(capacity: Capacity) -> Self {
        capacity.0
    }
}

impl FromStr for Capacity {
    type Err = ProtocolError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let value = raw
            .parse::<u8>()
            .map_err(|_| ProtocolError::InvalidCapacityString {
                input: raw.to_owned(),
            })?;
        Self::new(value)
    }
}

impl fmt::Display for Capacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Git repository object hash format inferred from commit ID length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GitObjectFormat {
    Sha1,
    Sha256,
}

impl GitObjectFormat {
    /// Git's wire name for this object format (`"sha1"` or `"sha256"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }
}

impl fmt::Display for GitObjectFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure, allocation-free check determining whether `bytes` is a valid 40-hex (SHA-1) or
/// 64-hex (SHA-256) Git commit object ID.
#[must_use]
pub fn parse_commit_format(bytes: &[u8]) -> Option<GitObjectFormat> {
    let format = match bytes.len() {
        40 => GitObjectFormat::Sha1,
        64 => GitObjectFormat::Sha256,
        _ => return None,
    };
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_hexdigit() {
            return None;
        }
        i += 1;
    }
    Some(format)
}

/// A validated Git commit object ID: 40 lowercase hex digits (SHA-1) or 64 lowercase hex digits
/// (SHA-256). Upper-case hex is accepted on input and normalized to lower-case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommitId {
    hex: String,
    format: GitObjectFormat,
}

impl CommitId {
    /// Returns the normalized lowercase hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.hex
    }

    /// Returns the Git object format (`Sha1` for 40 hex digits, `Sha256` for 64 hex digits).
    #[must_use]
    pub const fn object_format(&self) -> GitObjectFormat {
        self.format
    }
}

impl FromStr for CommitId {
    type Err = ProtocolError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let Some(format) = parse_commit_format(raw.as_bytes()) else {
            return Err(ProtocolError::InvalidCommitId {
                input: raw.to_owned(),
            });
        };
        Ok(Self {
            hex: raw.to_ascii_lowercase(),
            format,
        })
    }
}

impl fmt::Display for CommitId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex)
    }
}

impl Serialize for CommitId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CommitId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// A validated relative repository path (`/`-separated) safe for workspace caching.
///
/// Matches `berrit-core`'s `RepoPath` and `CachePaths` rules: rejects empty strings,
/// leading/trailing `/`, empty segments (`//`), `.` or `..` segments, and any control character,
/// while allowing literal backslashes (`\`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoPath(String);

impl RepoPath {
    /// Returns the validated relative path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Yields each validated path segment.
    #[must_use]
    pub fn segments(&self) -> std::str::Split<'_, char> {
        self.0.split('/')
    }
}

impl FromStr for RepoPath {
    type Err = ProtocolError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let valid = !raw.is_empty()
            && !raw.chars().any(char::is_control)
            && raw.split('/').all(|seg| !matches!(seg, "" | "." | ".."));
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(ProtocolError::InvalidRepoPath {
                input: raw.to_owned(),
            })
        }
    }
}

impl fmt::Display for RepoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RepoPath {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RepoPath {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Validates a Berrit organisation or repository slug: 1..=63 of ASCII `a-z`, `0-9`, `-`,
/// never starting with `-`.
#[must_use]
pub fn is_valid_slug(s: &str) -> bool {
    (1..=MAX_SLUG_LEN).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A validated repository cache scope `<org>/<repo>`, matching `berrit-core::ids::RepoName`.
///
/// Both `<org>` and `<repo>` are validated lowercase slugs, guaranteeing safe, collision-free
/// directory path segments on disk.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheScope {
    full: String,
    slash_idx: usize,
}

impl CacheScope {
    /// Constructs a `CacheScope` from validated `<org>` and `<repo>` slugs.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidCacheScope`] if either slug is invalid.
    pub fn new(org: &str, repo: &str) -> Result<Self, ProtocolError> {
        if is_valid_slug(org) && is_valid_slug(repo) {
            let full = format!("{org}/{repo}");
            Ok(Self {
                slash_idx: org.len(),
                full,
            })
        } else {
            Err(ProtocolError::InvalidCacheScope {
                input: format!("{org}/{repo}"),
            })
        }
    }

    /// Returns the `<org>` segment.
    #[must_use]
    pub fn org(&self) -> &str {
        &self.full[..self.slash_idx]
    }

    /// Returns the `<repo>` segment.
    #[must_use]
    pub fn repo(&self) -> &str {
        &self.full[self.slash_idx + 1..]
    }

    /// Returns the canonical `<org>/<repo>` string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.full
    }
}

impl FromStr for CacheScope {
    type Err = ProtocolError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let Some((org, repo)) = raw.split_once('/') else {
            return Err(ProtocolError::InvalidCacheScope {
                input: raw.to_owned(),
            });
        };
        if is_valid_slug(org) && is_valid_slug(repo) {
            Ok(Self {
                full: raw.to_owned(),
                slash_idx: org.len(),
            })
        } else {
            Err(ProtocolError::InvalidCacheScope {
                input: raw.to_owned(),
            })
        }
    }
}

impl fmt::Display for CacheScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.full)
    }
}

impl Serialize for CacheScope {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CacheScope {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Validated Berrit server base URL (`http://` or `https://`), normalized with no trailing slash.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerUrl(String);

impl ServerUrl {
    /// Returns the normalized base URL without any trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `POST /api/v1/orgs/{org}/runners`
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidSlug`] if `org` is not a valid organisation slug.
    pub fn register_runner_url(&self, org: &str) -> Result<String, ProtocolError> {
        if !is_valid_slug(org) {
            return Err(ProtocolError::InvalidSlug {
                input: org.to_owned(),
            });
        }
        Ok(format!("{}/api/v1/orgs/{org}/runners", self.0))
    }

    /// `POST /api/v1/{runners|operators|release-managers}/{id}/session`
    #[must_use]
    pub fn session_url(&self, holder: Holder, id: Uuid) -> String {
        format!("{}/api/v1/{}/{id}/session", self.0, holder.route_segment())
    }

    /// `POST /api/v1/runners/{id}/session`
    #[must_use]
    pub fn runner_session_url(&self, id: Uuid) -> String {
        self.session_url(Holder::Runner, id)
    }

    /// `POST /api/v1/runners/{id}/next` (optionally with `?timeout=N` clamped to
    /// [`MAX_POLL_TIMEOUT_SECS`]).
    #[must_use]
    pub fn next_job_url(&self, id: Uuid, timeout_secs: Option<u64>) -> String {
        match timeout_secs {
            Some(secs) => {
                let clamped = secs.min(MAX_POLL_TIMEOUT_SECS);
                format!("{}/api/v1/runners/{id}/next?timeout={clamped}", self.0)
            }
            None => format!("{}/api/v1/runners/{id}/next", self.0),
        }
    }

    /// `POST /api/v1/runners/{id}/heartbeat`
    #[must_use]
    pub fn heartbeat_url(&self, id: Uuid) -> String {
        format!("{}/api/v1/runners/{id}/heartbeat", self.0)
    }

    /// `DELETE /api/v1/runners/{id}`
    #[must_use]
    pub fn goodbye_url(&self, id: Uuid) -> String {
        format!("{}/api/v1/runners/{id}", self.0)
    }

    /// `GET /api/v1/jobs/{job_id}`
    #[must_use]
    pub fn job_state_url(&self, job_id: i64) -> String {
        format!("{}/api/v1/jobs/{job_id}", self.0)
    }

    /// `POST /api/v1/jobs/{job_id}/log`
    #[must_use]
    pub fn job_log_url(&self, job_id: i64) -> String {
        format!("{}/api/v1/jobs/{job_id}/log", self.0)
    }

    /// `POST /api/v1/jobs/{job_id}/result`
    #[must_use]
    pub fn job_result_url(&self, job_id: i64) -> String {
        format!("{}/api/v1/jobs/{job_id}/result", self.0)
    }
}

fn validate_authority(authority: &str) -> Result<(), &'static str> {
    if authority.is_empty() {
        return Err("missing host");
    }
    if authority.contains('@') {
        return Err("userinfo is not allowed in server URL");
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err("unclosed IPv6 literal");
        };
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return Err("invalid IPv6 address");
        }
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err("unexpected characters after IPv6 literal");
        };
        (ipv6, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };

    if host.is_empty() {
        return Err("empty host");
    }
    if !authority.starts_with('[') {
        let valid_labels = host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !valid_labels {
            return Err("invalid hostname");
        }
    }
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid port");
        }
        let Ok(port_num) = p.parse::<u16>() else {
            return Err("invalid port");
        };
        if port_num == 0 {
            return Err("port must be non-zero");
        }
    }
    Ok(())
}

impl FromStr for ServerUrl {
    type Err = ProtocolError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let err = |reason: &'static str| ProtocolError::InvalidServerUrl {
            input: raw.to_owned(),
            reason,
        };
        if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(err("URL must not contain whitespace or control characters"));
        }
        if raw.contains('?') || raw.contains('#') {
            return Err(err("base URL must not contain query or fragment"));
        }
        let (scheme, rest) = if let Some(rest) = raw.strip_prefix("https://") {
            ("https://", rest)
        } else if let Some(rest) = raw.strip_prefix("http://") {
            ("http://", rest)
        } else {
            return Err(err("scheme must be http:// or https://"));
        };

        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        validate_authority(authority).map_err(err)?;

        let trimmed_path = path.trim_end_matches('/');
        if trimmed_path.contains("//") || trimmed_path.contains('\\') {
            return Err(err("base path contains invalid separator"));
        }
        if trimmed_path.split('/').any(|seg| matches!(seg, "." | "..")) {
            return Err(err("base path must not contain `.` or `..` segments"));
        }
        Ok(Self(format!("{scheme}{authority}{trimmed_path}")))
    }
}

impl fmt::Display for ServerUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ServerUrl {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ServerUrl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// When Berrit expects a check (`berrit-core::check::Trigger`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trigger {
    Push,
    Approved,
    Train,
    Landed,
    Release,
}

impl Trigger {
    /// All trigger variants.
    pub const ALL: [Self; 5] = [
        Self::Push,
        Self::Approved,
        Self::Train,
        Self::Landed,
        Self::Release,
    ];

    /// Wire name of this trigger.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Approved => "approved",
            Self::Train => "train",
            Self::Landed => "landed",
            Self::Release => "release",
        }
    }
}

impl fmt::Display for Trigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Standing of a job as reported by `GET /jobs/{id}` (`berrit-core::api::runners::JobState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Wanted,
    Running,
    Ended,
    Cancelled,
}

impl JobState {
    /// All job state variants.
    pub const ALL: [Self; 4] = [Self::Wanted, Self::Running, Self::Ended, Self::Cancelled];

    /// Wire name of this job state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wanted => "wanted",
            Self::Running => "running",
            Self::Ended => "ended",
            Self::Cancelled => "cancelled",
        }
    }

    /// Returns `true` when the job will not run further (`Ended` or `Cancelled`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Ended | Self::Cancelled)
    }
}

impl fmt::Display for JobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A validated error summary for `POST /jobs/{id}/result` (`{"error": "..."}`).
///
/// Must be non-blank, at most [`MAX_ERROR_SUMMARY_BYTES`] (4 KiB) UTF-8 bytes, and contain no
/// control characters other than `\n`, `\r`, and `\t`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ErrorSummary(String);

impl ErrorSummary {
    /// Returns the validated error summary text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Sanitizes an arbitrary string into a guaranteed-valid [`ErrorSummary`], stripping
    /// forbidden control characters, falling back to `"runner error"` if blank, and truncating at
    /// a valid UTF-8 character boundary within [`MAX_ERROR_SUMMARY_BYTES`].
    #[must_use]
    pub fn from_lossy(raw: &str) -> Self {
        let mut cleaned = String::with_capacity(raw.len().min(MAX_ERROR_SUMMARY_BYTES));
        for ch in raw.chars() {
            let allowed = !ch.is_control() || matches!(ch, '\n' | '\r' | '\t');
            if !allowed {
                continue;
            }
            if cleaned.len() + ch.len_utf8() > MAX_ERROR_SUMMARY_BYTES {
                break;
            }
            cleaned.push(ch);
        }
        if cleaned.trim().is_empty() {
            Self("runner error".to_owned())
        } else {
            Self(cleaned)
        }
    }
}

impl FromStr for ErrorSummary {
    type Err = ProtocolError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let allowed = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t');
        if !raw.trim().is_empty()
            && raw.len() <= MAX_ERROR_SUMMARY_BYTES
            && raw.chars().all(allowed)
        {
            Ok(Self(raw.to_owned()))
        } else {
            Err(ProtocolError::InvalidErrorSummary)
        }
    }
}

impl fmt::Display for ErrorSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ErrorSummary {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ErrorSummary {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// A deterministic, zero-IO UTC timestamp representing an RFC 3339 instant on the wire.
///
/// Stored as whole Unix seconds plus sub-second nanoseconds (`0..1_000_000_000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    unix_secs: i64,
    nanos: u32,
}

impl Timestamp {
    /// Minimum representable RFC 3339 timestamp (`0000-01-01T00:00:00Z`).
    pub const MIN_UNIX_SECS: i64 = -62_167_219_200;
    /// Maximum representable RFC 3339 timestamp (`9999-12-31T23:59:59Z`).
    pub const MAX_UNIX_SECS: i64 = 253_402_300_799;

    /// Constructs a UTC timestamp from whole Unix seconds within
    /// `[MIN_UNIX_SECS, MAX_UNIX_SECS]`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::TimestampOutOfRange`] if `unix_secs` falls outside
    /// `0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z`.
    pub const fn from_unix_secs(unix_secs: i64) -> Result<Self, ProtocolError> {
        Self::from_unix_secs_nanos(unix_secs, 0)
    }

    /// Constructs a UTC timestamp from Unix seconds and sub-second nanoseconds
    /// (`0..1_000_000_000`) within `[MIN_UNIX_SECS, MAX_UNIX_SECS]`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::TimestampOutOfRange`] if `unix_secs` falls outside the RFC 3339
    /// range or `nanos >= 1_000_000_000`.
    pub const fn from_unix_secs_nanos(unix_secs: i64, nanos: u32) -> Result<Self, ProtocolError> {
        if unix_secs >= Self::MIN_UNIX_SECS
            && unix_secs <= Self::MAX_UNIX_SECS
            && nanos < 1_000_000_000
        {
            Ok(Self { unix_secs, nanos })
        } else {
            Err(ProtocolError::TimestampOutOfRange { unix_secs, nanos })
        }
    }

    /// Returns whole seconds since the Unix epoch (`1970-01-01T00:00:00Z`).
    #[must_use]
    pub const fn unix_secs(self) -> i64 {
        self.unix_secs
    }

    /// Returns sub-second nanoseconds (`0..1_000_000_000`).
    #[must_use]
    pub const fn subsec_nanos(self) -> u32 {
        self.nanos
    }

    /// Returns `self + delta_secs`, or `None` on overflow or if the result falls outside
    /// `[MIN_UNIX_SECS, MAX_UNIX_SECS]`.
    #[must_use]
    pub const fn checked_add_secs(self, delta_secs: i64) -> Option<Self> {
        match self.unix_secs.checked_add(delta_secs) {
            Some(unix_secs)
                if unix_secs >= Self::MIN_UNIX_SECS && unix_secs <= Self::MAX_UNIX_SECS =>
            {
                Some(Self {
                    unix_secs,
                    nanos: self.nanos,
                })
            }
            _ => None,
        }
    }

    /// Whole seconds from `self` until `other` (saturating; negative when `other < self`).
    #[must_use]
    pub const fn secs_until(self, other: Self) -> i64 {
        let diff = other.unix_secs.saturating_sub(self.unix_secs);
        if other.nanos < self.nanos {
            diff.saturating_sub(1)
        } else {
            diff
        }
    }
}

/// Converts civil date (proleptic Gregorian) to days since `1970-01-01` (Howard Hinnant algorithm).
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Converts days since `1970-01-01` back to `(year, month, day)` in proleptic Gregorian calendar.
const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (year, m as u32, d as u32)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_ascii_digits<T: FromStr>(bytes: &[u8]) -> Option<T> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse::<T>().ok()
}

impl FromStr for Timestamp {
    type Err = ProtocolError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let err = || ProtocolError::InvalidTimestamp {
            input: raw.to_owned(),
        };
        let b = raw.as_bytes();
        // Minimum length: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes)
        if b.len() < 20 {
            return Err(err());
        }
        if b[4] != b'-'
            || b[7] != b'-'
            || !matches!(b[10], b'T' | b't')
            || b[13] != b':'
            || b[16] != b':'
        {
            return Err(err());
        }
        let year: i64 = parse_ascii_digits(&b[0..4]).ok_or_else(err)?;
        let month: u32 = parse_ascii_digits(&b[5..7]).ok_or_else(err)?;
        let day: u32 = parse_ascii_digits(&b[8..10]).ok_or_else(err)?;
        let hour: u32 = parse_ascii_digits(&b[11..13]).ok_or_else(err)?;
        let minute: u32 = parse_ascii_digits(&b[14..16]).ok_or_else(err)?;
        let second: u32 = parse_ascii_digits(&b[17..19]).ok_or_else(err)?;

        if !(1..=12).contains(&month)
            || day < 1
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return Err(err());
        }

        let mut pos = 19;
        let nanos: u32 = if b.get(pos) == Some(&b'.') {
            pos += 1;
            let frac_start = pos;
            while pos < b.len() && b[pos].is_ascii_digit() {
                pos += 1;
            }
            let frac_len = pos - frac_start;
            if frac_len == 0 || frac_len > 9 {
                return Err(err());
            }
            let mut val: u32 = 0;
            for &digit in &b[frac_start..pos] {
                val = val * 10 + u32::from(digit - b'0');
            }
            for _ in frac_len..9 {
                val *= 10;
            }
            val
        } else {
            0
        };

        let tz = &b[pos..];
        let offset_secs: i64 = match tz {
            [b'Z' | b'z'] => 0,
            [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
                let off_h: i64 = parse_ascii_digits(&[*h1, *h2]).ok_or_else(err)?;
                let off_m: i64 = parse_ascii_digits(&[*m1, *m2]).ok_or_else(err)?;
                if off_h > 23 || off_m > 59 {
                    return Err(err());
                }
                let mag = off_h * 3600 + off_m * 60;
                if *sign == b'+' { mag } else { -mag }
            }
            _ => return Err(err()),
        };

        let days = days_from_civil(year, month, day);
        let secs_of_day = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
        let unix_secs = days
            .checked_mul(86_400)
            .and_then(|d| d.checked_add(secs_of_day))
            .and_then(|s| s.checked_sub(offset_secs))
            .ok_or_else(err)?;

        if !(Self::MIN_UNIX_SECS..=Self::MAX_UNIX_SECS).contains(&unix_secs) {
            return Err(err());
        }

        Ok(Self { unix_secs, nanos })
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.unix_secs.div_euclid(86_400);
        let secs_of_day = self.unix_secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = secs_of_day / 3600;
        let minute = (secs_of_day % 3600) / 60;
        let second = secs_of_day % 60;
        if self.nanos == 0 {
            write!(
                f,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
            )
        } else {
            let mut frac = format!("{:09}", self.nanos);
            while frac.ends_with('0') {
                frac.pop();
            }
            write!(
                f,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{frac}Z"
            )
        }
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Request body `{}` for `POST /runners/{id}/session` asking for a fresh nonce.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAsk {}

/// Request body `{nonce, ml_dsa_65, ed25519}` for `POST /runners/{id}/session` proving key possession.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionProve {
    pub nonce: String,
    pub ml_dsa_65: String,
    pub ed25519: String,
}

/// Response from `POST /runners/{id}/session {}`: a nonce good until `until`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionNonce {
    pub nonce: String,
    pub until: Timestamp,
}

/// Response from `POST /runners/{id}/session {nonce, ml_dsa_65, ed25519}`: a bearer session token.
///
/// The bearer token is held in zeroized memory and redacted from [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken {
    session: Zeroized<String>,
    until: Timestamp,
}

impl SessionToken {
    /// Creates a `SessionToken` from its bearer string and expiry timestamp.
    #[must_use]
    pub fn new(session: String, until: Timestamp) -> Self {
        Self {
            session: Zeroized::new(session),
            until,
        }
    }

    /// Exposes the bearer token string for the `Authorization: Bearer` header.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.session
    }

    /// Returns when the session expires (UTC).
    #[must_use]
    pub const fn until(&self) -> Timestamp {
        self.until
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionToken")
            .field("session", &"[REDACTED]")
            .field("until", &self.until)
            .finish()
    }
}

#[derive(Serialize)]
struct WireSessionTokenRef<'a> {
    session: &'a str,
    until: Timestamp,
}

#[derive(Deserialize)]
struct WireSessionToken {
    session: String,
    until: Timestamp,
}

impl Serialize for SessionToken {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        WireSessionTokenRef {
            session: self.token(),
            until: self.until,
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for SessionToken {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let wire = WireSessionToken::deserialize(d)?;
        Ok(Self::new(wire.session, wire.until))
    }
}

/// Public keys payload for `POST /orgs/{org}/runners` (`berrit-core::runners::keys::Pems`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerKeysPayload {
    pub ml_dsa_65: String,
    pub ed25519: String,
}

/// Request body for `POST /orgs/{org}/runners` (`berrit-core::api::runners::Registration`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub name: RunnerName,
    pub labels: Labels,
    pub capacity: Capacity,
    pub keys: RunnerKeysPayload,
    #[serde(default)]
    pub ephemeral: bool,
}

impl Registration {
    /// Checks cross-field registration invariants enforced by Berrit.
    ///
    /// # Errors
    /// Returns [`ProtocolError::EphemeralCapacityInvalid`] when `ephemeral` is `true` and
    /// `capacity` is not `1`.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.ephemeral && self.capacity.get() != 1 {
            return Err(ProtocolError::EphemeralCapacityInvalid {
                capacity: self.capacity.get(),
            });
        }
        Ok(())
    }
}

/// Response body from `POST /orgs/{org}/runners` (`berrit-core::api::runners::Registered`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registered {
    pub id: Uuid,
    pub fingerprint: String,
}

/// Workspace cache specification carried inside [`Job`] (`berrit-core::api::runners::Cache`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheSpec {
    pub scope: CacheScope,
    #[serde(default)]
    pub paths: Vec<RepoPath>,
}

mod serde_zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        value: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

/// A CI job handed to a runner by `POST /runners/{id}/next` (`berrit-core::api::runners::Job`).
///
/// `credential` and `oidc_token` are held in [`Zeroizing<String>`] and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub id: i64,
    pub repo: CacheScope,
    pub remote: String,
    pub fetch: String,
    #[serde(with = "serde_zeroizing_string")]
    pub credential: Zeroizing<String>,
    pub commit: CommitId,
    pub check: String,
    pub run: String,
    pub trigger: Trigger,
    pub timeout: u64,
    pub change: u32,
    pub target: String,
    #[serde(default)]
    pub labels: BTreeSet<Label>,
    pub cache: CacheSpec,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(with = "serde_zeroizing_string")]
    pub oidc_token: Zeroizing<String>,
}

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Job")
            .field("id", &self.id)
            .field("repo", &self.repo)
            .field("remote", &self.remote)
            .field("fetch", &self.fetch)
            .field("credential", &"[REDACTED]")
            .field("commit", &self.commit)
            .field("check", &self.check)
            .field("run", &self.run)
            .field("trigger", &self.trigger)
            .field("timeout", &self.timeout)
            .field("change", &self.change)
            .field("target", &self.target)
            .field("labels", &self.labels)
            .field("cache", &self.cache)
            .field("env", &self.env)
            .field("oidc_token", &"[REDACTED]")
            .finish()
    }
}

/// Response body from `POST /runners/{id}/heartbeat` or idle `POST /runners/{id}/next`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keep {
    pub keep: Vec<CacheScope>,
}

/// Untagged response from `POST /runners/{id}/next`: either a [`Job`] or idle [`Keep`] list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NextResponse {
    Job(Box<Job>),
    Keep(Keep),
}

/// Response body from `GET /jobs/{id}` (`berrit-core::api::runners::JobStanding`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStateResponse {
    pub state: JobState,
}

/// A validated UTF-8 log chunk guaranteed to be at most [`MAX_LOG_CHUNK_BYTES`] (1 MiB).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BoundedLog(String);

impl BoundedLog {
    /// Constructs a `BoundedLog` if `log.len() <= MAX_LOG_CHUNK_BYTES`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::LogChunkTooLarge`] if `log` exceeds [`MAX_LOG_CHUNK_BYTES`].
    pub fn new(log: String) -> Result<Self, ProtocolError> {
        if log.len() > MAX_LOG_CHUNK_BYTES {
            return Err(ProtocolError::LogChunkTooLarge { len: log.len() });
        }
        Ok(Self(log))
    }

    /// Returns the bounded log text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes this wrapper and returns the inner `String`.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl TryFrom<String> for BoundedLog {
    type Error = ProtocolError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl FromStr for BoundedLog {
    type Err = ProtocolError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if raw.len() > MAX_LOG_CHUNK_BYTES {
            return Err(ProtocolError::LogChunkTooLarge { len: raw.len() });
        }
        Ok(Self(raw.to_owned()))
    }
}

impl fmt::Display for BoundedLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for BoundedLog {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BoundedLog {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Terminal outcome of a job reported to `POST /jobs/{id}/result`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobOutcome {
    Exit(i32),
    Error(ErrorSummary),
}

/// Request body for `POST /jobs/{id}/result` (`berrit-core::api::runners::JobReport`).
///
/// Wire format is `{"exit": <code>}` or `{"error": "<summary>"}`, with an optional `"log"` tail
/// statically guaranteed via [`BoundedLog`] to be valid UTF-8 and at most [`MAX_LOG_CHUNK_BYTES`]
/// (1 MiB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobReport {
    outcome: JobOutcome,
    log: Option<BoundedLog>,
}

impl JobReport {
    /// Constructs an `Exit` report, enforcing the 1 MiB limit on `log`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::LogChunkTooLarge`] if `log` exceeds [`MAX_LOG_CHUNK_BYTES`].
    pub fn exit(exit: i32, log: Option<String>) -> Result<Self, ProtocolError> {
        let log = log.map(BoundedLog::new).transpose()?;
        Ok(Self {
            outcome: JobOutcome::Exit(exit),
            log,
        })
    }

    /// Constructs an `Error` report, enforcing the 1 MiB limit on `log`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::LogChunkTooLarge`] if `log` exceeds [`MAX_LOG_CHUNK_BYTES`].
    pub fn error(error: ErrorSummary, log: Option<String>) -> Result<Self, ProtocolError> {
        let log = log.map(BoundedLog::new).transpose()?;
        Ok(Self {
            outcome: JobOutcome::Error(error),
            log,
        })
    }

    /// Returns the terminal outcome (`Exit` or `Error`).
    #[must_use]
    pub const fn outcome(&self) -> &JobOutcome {
        &self.outcome
    }

    /// Returns the process exit status when this report carries an exit code.
    #[must_use]
    pub const fn exit_code(&self) -> Option<i32> {
        match self.outcome {
            JobOutcome::Exit(code) => Some(code),
            JobOutcome::Error(_) => None,
        }
    }

    /// Returns the error summary when this report carries a runner error.
    #[must_use]
    pub const fn error_summary(&self) -> Option<&ErrorSummary> {
        match &self.outcome {
            JobOutcome::Error(summary) => Some(summary),
            JobOutcome::Exit(_) => None,
        }
    }

    /// Returns the optional final log chunk.
    #[must_use]
    pub fn log(&self) -> Option<&str> {
        self.log.as_ref().map(BoundedLog::as_str)
    }

    /// Returns the optional validated [`BoundedLog`].
    #[must_use]
    pub const fn bounded_log(&self) -> Option<&BoundedLog> {
        self.log.as_ref()
    }
}

#[derive(Serialize)]
struct WireExitReport<'a> {
    exit: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    log: Option<&'a str>,
}

#[derive(Serialize)]
struct WireErrorReport<'a> {
    error: &'a ErrorSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    log: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJobReport {
    exit: Option<i32>,
    error: Option<ErrorSummary>,
    log: Option<BoundedLog>,
}

impl Serialize for JobReport {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match &self.outcome {
            JobOutcome::Exit(exit) => WireExitReport {
                exit: *exit,
                log: self.log(),
            }
            .serialize(s),
            JobOutcome::Error(error) => WireErrorReport {
                error,
                log: self.log(),
            }
            .serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for JobReport {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = RawJobReport::deserialize(d)?;
        match (raw.exit, raw.error) {
            (Some(exit), None) => Ok(Self {
                outcome: JobOutcome::Exit(exit),
                log: raw.log,
            }),
            (None, Some(error)) => Ok(Self {
                outcome: JobOutcome::Error(error),
                log: raw.log,
            }),
            _ => Err(serde::de::Error::custom(ProtocolError::InvalidJobReport)),
        }
    }
}

/// Standard Berrit API error envelope: `{"error": {"code": "...", "message": "..."}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub error: ErrorDetail,
}

/// Inner detail of a Berrit API error response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Proves that `parse_commit_format` accepts a slice iff its length is 40 (returning `Sha1`)
    /// or 64 (returning `Sha256`) and every byte is ASCII hex.
    #[kani::proof]
    #[kani::unwind(66)]
    fn commit_id_validation_accepts_only_40_or_64_hex() {
        let len: usize = kani::any();
        kani::assume(len <= 64);
        let fill: u8 = kani::any();
        let mut buf = [fill; 64];
        let mut_idx: usize = kani::any();
        kani::assume(mut_idx < 64);
        let alt: u8 = kani::any();
        buf[mut_idx] = alt;

        let slice = &buf[..len];
        let all_hex = if len == 0 {
            true
        } else if len == 1 && mut_idx == 0 {
            alt.is_ascii_hexdigit()
        } else if mut_idx < len {
            fill.is_ascii_hexdigit() && alt.is_ascii_hexdigit()
        } else {
            fill.is_ascii_hexdigit()
        };
        let res = parse_commit_format(slice);
        match (len, all_hex) {
            (40, true) => {
                assert!(res == Some(GitObjectFormat::Sha1));
            }
            (64, true) => {
                assert!(res == Some(GitObjectFormat::Sha256));
            }
            _ => {
                assert!(res.is_none());
            }
        }
    }

    /// Proves that `Capacity::new` accepts exactly `1..=100` for every possible `u8`.
    #[kani::proof]
    fn capacity_bounds_hold() {
        let raw: u8 = kani::any();
        match Capacity::new(raw) {
            Ok(cap) => {
                assert!(raw >= MIN_CAPACITY && raw <= MAX_CAPACITY);
                assert!(cap.get() == raw);
                assert!(cap.as_usize() == usize::from(raw));
            }
            Err(_) => {
                assert!(raw == 0 || raw > MAX_CAPACITY);
            }
        }
    }

    /// Proves `Timestamp::from_unix_secs_nanos` accepts strictly `[MIN_UNIX_SECS, MAX_UNIX_SECS]`
    /// and `nanos < 1_000_000_000`.
    #[kani::proof]
    fn timestamp_range_bounds_hold() {
        let secs: i64 = kani::any();
        let nanos: u32 = kani::any();
        let in_range = (Timestamp::MIN_UNIX_SECS..=Timestamp::MAX_UNIX_SECS).contains(&secs)
            && nanos < 1_000_000_000;
        match Timestamp::from_unix_secs_nanos(secs, nanos) {
            Ok(ts) => {
                assert!(in_range);
                assert!(ts.unix_secs() == secs);
                assert!(ts.subsec_nanos() == nanos);
            }
            Err(_) => {
                assert!(!in_range);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::btree_set;
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn sample_job_json(commit: &str, trigger: &str, with_env: bool) -> serde_json::Value {
        let mut obj = json!({
            "id": 42,
            "repo": "acme/web",
            "remote": "https://app.berrit.dev/git/acme/web",
            "fetch": "refs/heads/main",
            "credential": "berrit_job_secret_token",
            "commit": commit,
            "check": "test",
            "run": "just check",
            "trigger": trigger,
            "timeout": 1800,
            "change": 7,
            "target": "main",
            "labels": ["nixos", "x86_64-linux"],
            "cache": {
                "scope": "acme/web",
                "paths": ["target", "web/node_modules"]
            },
            "oidc_token": "eyJhbGciOiJFUzI1NiJ9.payload.sig"
        });
        if with_env {
            obj["env"] = json!({
                "BERRIT_SERVICE": "api",
                "BERRIT_ENVIRONMENT": "production"
            });
        }
        obj
    }

    #[test]
    fn wire_dtos_match_berrit_core_shapes() {
        assert_eq!(serde_json::to_string(&SessionAsk {}).unwrap(), "{}");

        let sha1 = "0123456789abcdef0123456789abcdef01234567";
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let job_val = sample_job_json(sha1, "push", false);
        let next: NextResponse = serde_json::from_value(job_val.clone()).unwrap();
        match &next {
            NextResponse::Job(job) => {
                assert_eq!(job.id, 42);
                assert_eq!(job.commit.object_format(), GitObjectFormat::Sha1);
                assert!(job.env.is_empty());
                assert_eq!(job.timeout, 1800);
                assert_eq!(job.change, 7);
                let dbg = format!("{job:?}");
                assert!(!dbg.contains("berrit_job_secret_token"));
                assert!(!dbg.contains("eyJhbGciOiJFUzI1NiJ9"));
            }
            NextResponse::Keep(_) => panic!("expected Job"),
        }
        // Empty `env` is omitted when serializing, matching berrit-core.
        let serialized = serde_json::to_value(&next).unwrap();
        assert!(serialized.get("env").is_none());

        let release_val = sample_job_json(sha256, "release", true);
        let release_job: Job = serde_json::from_value(release_val).unwrap();
        assert_eq!(release_job.commit.object_format(), GitObjectFormat::Sha256);
        assert_eq!(release_job.trigger, Trigger::Release);
        assert_eq!(
            release_job.env.get("BERRIT_SERVICE").map(String::as_str),
            Some("api")
        );

        let keep_val = json!({"keep": ["acme/web", "acme/api"]});
        let idle: NextResponse = serde_json::from_value(keep_val).unwrap();
        assert_eq!(
            idle,
            NextResponse::Keep(Keep {
                keep: vec!["acme/web".parse().unwrap(), "acme/api".parse().unwrap()]
            })
        );

        let state: JobStateResponse = serde_json::from_str(r#"{"state":"cancelled"}"#).unwrap();
        assert_eq!(state.state, JobState::Cancelled);
        assert!(state.state.is_terminal());

        let env: ErrorEnvelope =
            serde_json::from_str(r#"{"error":{"code":"too_many_requests","message":"slow down"}}"#)
                .unwrap();
        assert_eq!(env.error.code, "too_many_requests");
        assert_eq!(env.error.message, "slow down");

        // SessionToken serializes via borrowing without altering wire format.
        let sess = SessionToken::new(
            "berrit_sess_secret".to_owned(),
            Timestamp::from_unix_secs(1_700_000_000).unwrap(),
        );
        let sess_json = serde_json::to_string(&sess).unwrap();
        let sess_back: SessionToken = serde_json::from_str(&sess_json).unwrap();
        assert_eq!(sess_back, sess);
        assert!(format!("{sess:?}").contains("[REDACTED]"));

        // Capacity::from_str distinguishes out-of-range u8 vs non-numeric / overflow strings.
        assert_eq!(
            "0".parse::<Capacity>().unwrap_err(),
            ProtocolError::InvalidCapacity { value: 0 }
        );
        assert_eq!(
            "101".parse::<Capacity>().unwrap_err(),
            ProtocolError::InvalidCapacity { value: 101 }
        );
        assert_eq!(
            "256".parse::<Capacity>().unwrap_err(),
            ProtocolError::InvalidCapacityString {
                input: "256".to_owned()
            }
        );
        assert_eq!(
            "abc".parse::<Capacity>().unwrap_err(),
            ProtocolError::InvalidCapacityString {
                input: "abc".to_owned()
            }
        );

        // RepoPath matches berrit-core: allows literal `\`, rejects traversal / empty / control.
        let backslash_path: RepoPath = r"dir\file/sub".parse().unwrap();
        assert_eq!(backslash_path.as_str(), r"dir\file/sub");
        for bad in [
            "", "/abs", "a/", "a//b", ".", "..", "a/./b", "a/../b", "a\0b",
        ] {
            assert!(bad.parse::<RepoPath>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn job_report_enforces_exclusive_end_and_one_mib_log_bound() {
        let exit_report: JobReport = serde_json::from_str(r#"{"exit":0}"#).unwrap();
        assert_eq!(exit_report, JobReport::exit(0, None).unwrap());
        assert_eq!(exit_report.exit_code(), Some(0));
        assert_eq!(exit_report.error_summary(), None);
        assert_eq!(exit_report.outcome(), &JobOutcome::Exit(0));
        assert_eq!(exit_report.bounded_log(), None);

        let err_report: JobReport =
            serde_json::from_str(r#"{"error":"checkout failed","log":"tail\n"}"#).unwrap();
        assert_eq!(err_report.exit_code(), None);
        assert_eq!(
            err_report.error_summary().map(ErrorSummary::as_str),
            Some("checkout failed")
        );
        assert_eq!(err_report.log(), Some("tail\n"));
        assert_eq!(
            err_report.bounded_log().map(BoundedLog::as_str),
            Some("tail\n")
        );
        assert_eq!(
            serde_json::to_value(&err_report).unwrap(),
            json!({"error": "checkout failed", "log": "tail\n"})
        );
        assert_eq!(
            serde_json::to_value(JobReport::exit(2, None).unwrap()).unwrap(),
            json!({"exit": 2})
        );

        for bad in [
            "{}",
            r#"{"exit":0,"error":"x"}"#,
            r#"{"log":"only log"}"#,
            r#"{"exit":0,"code":1}"#,
            r#"{"error":"   "}"#,
        ] {
            assert!(serde_json::from_str::<JobReport>(bad).is_err(), "{bad}");
        }

        let max_log = "a".repeat(MAX_LOG_CHUNK_BYTES);
        assert!(BoundedLog::new(max_log.clone()).is_ok());
        assert!(JobReport::exit(0, Some(max_log)).is_ok());
        let too_big = "a".repeat(MAX_LOG_CHUNK_BYTES + 1);
        assert!(matches!(
            BoundedLog::new(too_big.clone()),
            Err(ProtocolError::LogChunkTooLarge { .. })
        ));
        assert!(matches!(
            JobReport::exit(0, Some(too_big)),
            Err(ProtocolError::LogChunkTooLarge { .. })
        ));
    }

    #[test]
    fn server_url_normalizes_and_builds_all_runner_endpoints() {
        let base: ServerUrl = "https://app.berrit.dev///".parse().unwrap();
        assert_eq!(base.as_str(), "https://app.berrit.dev");
        let id = Uuid::parse_str("0193b4c8-7f2e-7a51-9c3d-5e6f70819203").unwrap();
        assert_eq!(
            base.register_runner_url("acme").unwrap(),
            "https://app.berrit.dev/api/v1/orgs/acme/runners"
        );
        assert!(base.register_runner_url("../evil").is_err());
        assert_eq!(
            base.session_url(Holder::Runner, id),
            "https://app.berrit.dev/api/v1/runners/0193b4c8-7f2e-7a51-9c3d-5e6f70819203/session"
        );
        assert_eq!(
            base.session_url(Holder::Operator, id),
            "https://app.berrit.dev/api/v1/operators/0193b4c8-7f2e-7a51-9c3d-5e6f70819203/session"
        );
        assert_eq!(
            base.session_url(Holder::Manager, id),
            "https://app.berrit.dev/api/v1/release-managers/0193b4c8-7f2e-7a51-9c3d-5e6f70819203/session"
        );
        assert_eq!(
            base.next_job_url(id, None),
            "https://app.berrit.dev/api/v1/runners/0193b4c8-7f2e-7a51-9c3d-5e6f70819203/next"
        );
        assert_eq!(
            base.next_job_url(id, Some(99)),
            "https://app.berrit.dev/api/v1/runners/0193b4c8-7f2e-7a51-9c3d-5e6f70819203/next?timeout=25"
        );
        assert_eq!(
            base.heartbeat_url(id),
            "https://app.berrit.dev/api/v1/runners/0193b4c8-7f2e-7a51-9c3d-5e6f70819203/heartbeat"
        );
        assert_eq!(
            base.goodbye_url(id),
            "https://app.berrit.dev/api/v1/runners/0193b4c8-7f2e-7a51-9c3d-5e6f70819203"
        );
        assert_eq!(
            base.job_state_url(7),
            "https://app.berrit.dev/api/v1/jobs/7"
        );
        assert_eq!(
            base.job_log_url(7),
            "https://app.berrit.dev/api/v1/jobs/7/log"
        );
        assert_eq!(
            base.job_result_url(7),
            "https://app.berrit.dev/api/v1/jobs/7/result"
        );

        let ipv6: ServerUrl = "http://[::1]:8080/".parse().unwrap();
        assert_eq!(ipv6.as_str(), "http://[::1]:8080");

        for bad in [
            "",
            "ftp://example.com",
            "https://",
            "https://user:pass@example.com",
            "https://example.com?x=1",
            "https://example.com#frag",
            "https://example.com:0",
            "https://example.com:0000",
            "http://[::1]:0",
            "https://example.com:99999",
            "https://...",
            "https://.example.com",
            "https://example.com.",
            "https://a..b.com",
            "https://-bad.com",
            "https://bad-.com",
            "https://example.com/a//b",
            "https://example.com/..",
            "https://example.com/a/../b",
            "https://example.com/./a",
            "https://example.com/with space",
        ] {
            assert!(bad.parse::<ServerUrl>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn timestamp_parses_rfc3339_offsets_and_leap_years() {
        let epoch: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
        assert_eq!(epoch.unix_secs(), 0);
        assert_eq!(epoch.to_string(), "1970-01-01T00:00:00Z");

        let with_offset: Timestamp = "2026-12-21T19:00:00.5+01:00".parse().unwrap();
        let utc: Timestamp = "2026-12-21T18:00:00.500Z".parse().unwrap();
        assert_eq!(with_offset, utc);
        assert_eq!(with_offset.to_string(), "2026-12-21T18:00:00.5Z");

        assert!("2024-02-29T12:00:00Z".parse::<Timestamp>().is_ok());
        assert!("2023-02-29T12:00:00Z".parse::<Timestamp>().is_err());
        assert!("2000-02-29T00:00:00Z".parse::<Timestamp>().is_ok());
        assert!("1900-02-29T00:00:00Z".parse::<Timestamp>().is_err());

        // RFC 3339 boundary endpoints round-trip cleanly; offsets pushing outside 0000..=9999 fail.
        let min_ts: Timestamp = "0000-01-01T00:00:00Z".parse().unwrap();
        assert_eq!(min_ts.unix_secs(), Timestamp::MIN_UNIX_SECS);
        assert_eq!(min_ts.to_string(), "0000-01-01T00:00:00Z");
        assert_eq!(min_ts.checked_add_secs(-1), None);

        let max_ts: Timestamp = "9999-12-31T23:59:59.999999999Z".parse().unwrap();
        assert_eq!(max_ts.unix_secs(), Timestamp::MAX_UNIX_SECS);
        assert_eq!(max_ts.to_string(), "9999-12-31T23:59:59.999999999Z");
        assert_eq!(max_ts.checked_add_secs(1), None);

        assert!("9999-12-31T23:59:59-01:00".parse::<Timestamp>().is_err());
        assert!("0000-01-01T00:00:00+01:00".parse::<Timestamp>().is_err());

        assert!(matches!(
            Timestamp::from_unix_secs(Timestamp::MIN_UNIX_SECS - 1),
            Err(ProtocolError::TimestampOutOfRange { .. })
        ));
        assert!(matches!(
            Timestamp::from_unix_secs(Timestamp::MAX_UNIX_SECS + 1),
            Err(ProtocolError::TimestampOutOfRange { .. })
        ));
        assert!(matches!(
            Timestamp::from_unix_secs_nanos(0, 1_000_000_000),
            Err(ProtocolError::TimestampOutOfRange { .. })
        ));
    }

    #[test]
    fn registration_rejects_ephemeral_with_capacity_gt_one() {
        let reg = Registration {
            name: "ephemeral-1".parse().unwrap(),
            labels: Labels::empty(),
            capacity: Capacity::new(2).unwrap(),
            keys: RunnerKeysPayload {
                ml_dsa_65: "ml".to_owned(),
                ed25519: "ed".to_owned(),
            },
            ephemeral: true,
        };
        assert!(matches!(
            reg.validate(),
            Err(ProtocolError::EphemeralCapacityInvalid { capacity: 2 })
        ));
    }

    proptest! {
        #[test]
        fn runner_name_matches_spec_for_arbitrary_strings(raw in any::<String>()) {
            let trimmed = raw.trim();
            let should_accept = (1..=MAX_RUNNER_NAME_LEN).contains(&trimmed.chars().count())
                && !trimmed.chars().any(char::is_control);

            match raw.parse::<RunnerName>() {
                Ok(parsed) => {
                    prop_assert!(should_accept);
                    prop_assert_eq!(parsed.as_str(), trimmed);
                    prop_assert_eq!(parsed.to_string(), trimmed);
                    let reparsed: RunnerName = parsed.to_string().parse().unwrap();
                    prop_assert_eq!(reparsed, parsed);
                }
                Err(_) => prop_assert!(!should_accept),
            }
        }

        #[test]
        fn label_matches_spec(raw in any::<String>()) {
            let valid = (1..=MAX_LABEL_LEN).contains(&raw.len())
                && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-:/+=".contains(&b));
            match raw.parse::<Label>() {
                Ok(label) => {
                    prop_assert!(valid);
                    prop_assert_eq!(label.as_str(), raw.as_str());
                    let json = serde_json::to_string(&label).unwrap();
                    let back: Label = serde_json::from_str(&json).unwrap();
                    prop_assert_eq!(back, label);
                }
                Err(_) => prop_assert!(!valid),
            }
        }

        #[test]
        fn labels_enforces_max_twenty(items in btree_set("[a-z0-9_-]{1,8}", 0..30)) {
            let set: BTreeSet<Label> = items.into_iter().map(|s| s.parse().unwrap()).collect();
            let len = set.len();
            match Labels::new(set) {
                Ok(labels) => {
                    prop_assert!(len <= MAX_LABELS);
                    prop_assert_eq!(labels.len(), len);
                    let json = serde_json::to_string(&labels).unwrap();
                    let back: Labels = serde_json::from_str(&json).unwrap();
                    prop_assert_eq!(back, labels);
                }
                Err(_) => prop_assert!(len > MAX_LABELS),
            }
        }

        #[test]
        fn commit_id_normalizes_hex_and_detects_format(
            hex in "[0-9a-fA-F]{40}|[0-9a-fA-F]{64}",
        ) {
            let commit: CommitId = hex.parse().unwrap();
            let expected_fmt = if hex.len() == 40 {
                GitObjectFormat::Sha1
            } else {
                GitObjectFormat::Sha256
            };
            prop_assert_eq!(commit.object_format(), expected_fmt);
            prop_assert_eq!(commit.as_str(), hex.to_ascii_lowercase());
            let json = serde_json::to_string(&commit).unwrap();
            let back: CommitId = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(back, commit);
        }

        #[test]
        fn repo_path_matches_safety_rules(raw in any::<String>()) {
            let valid = !raw.is_empty()
                && !raw.chars().any(char::is_control)
                && raw.split('/').all(|seg| !matches!(seg, "" | "." | ".."));
            match raw.parse::<RepoPath>() {
                Ok(path) => {
                    prop_assert!(valid);
                    prop_assert_eq!(path.as_str(), raw.as_str());
                }
                Err(_) => prop_assert!(!valid),
            }
        }

        #[test]
        fn cache_scope_roundtrips_valid_slugs(
            org in "[a-z0-9][a-z0-9-]{0,20}",
            repo in "[a-z0-9][a-z0-9-]{0,20}",
        ) {
            let joined = format!("{org}/{repo}");
            let scope: CacheScope = joined.parse().unwrap();
            prop_assert_eq!(scope.org(), org.as_str());
            prop_assert_eq!(scope.repo(), repo.as_str());
            prop_assert_eq!(scope.to_string(), joined);
        }

        #[test]
        fn error_summary_from_lossy_always_produces_valid_summary(raw in any::<String>()) {
            let summary = ErrorSummary::from_lossy(&raw);
            prop_assert!(summary.as_str().parse::<ErrorSummary>().is_ok());
            prop_assert!(summary.as_str().len() <= MAX_ERROR_SUMMARY_BYTES);
            prop_assert!(!summary.as_str().trim().is_empty());
        }

        #[test]
        fn timestamp_display_parse_roundtrips(
            unix_secs in Timestamp::MIN_UNIX_SECS..=Timestamp::MAX_UNIX_SECS,
            nanos in 0_u32..1_000_000_000_u32,
        ) {
            let ts = Timestamp::from_unix_secs_nanos(unix_secs, nanos).unwrap();
            let rendered = ts.to_string();
            let parsed: Timestamp = rendered.parse().unwrap();
            prop_assert_eq!(parsed, ts);
            prop_assert_eq!(parsed.to_string(), rendered);
        }
    }
}
