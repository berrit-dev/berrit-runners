//! Self-hosted CI runner daemon, CLI, Git/cache/execution engines, and HTTP client for Berrit.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod cache_fs;
pub mod cli;
pub mod client;
pub mod config;
pub mod daemon;
pub mod executor;
pub mod git;
