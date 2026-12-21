//! Fuzz target for `berrit_runner_core::{cache, execution, state}` invariants.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use berrit_runner_core::Zeroizing;
use berrit_runner_core::cache::{
    ScopeUsage, check_resolved_containment, plan_evictions, plan_stale_evictions,
};
use berrit_runner_core::execution::{
    BASE_ENV_ALLOWLIST, BubblewrapConfig, IsolationMode, RepoEnv, RepoRootFiles,
    build_execution_command, build_git_fetch_env, build_job_env, detect_repo_env,
};
use berrit_runner_core::protocol::{CacheScope, CacheSpec, Job, Trigger};
use berrit_runner_core::state::utf8_tail_bounded;
use libfuzzer_sys::fuzz_target;

fn split_nul_args(bytes: &[u8]) -> Vec<&str> {
    let body = bytes
        .strip_suffix(b"\0")
        .expect("bwrap --args payload must end with a trailing NUL byte");
    body.split(|&b| b == 0)
        .map(|part| std::str::from_utf8(part).expect("bwrap --args token must be valid UTF-8"))
        .collect()
}

fn expected_bwrap_fd_args(env: &BTreeMap<String, String>) -> Vec<&str> {
    let mut out = Vec::with_capacity(1 + env.len() * 3);
    out.push("--clearenv");
    for (k, v) in env {
        out.push("--setenv");
        out.push(k.as_str());
        out.push(v.as_str());
    }
    out
}

#[derive(Debug, Arbitrary)]
struct CacheExecFuzzInput {
    root_parts: Vec<String>,
    target_parts: Vec<String>,
    usage_specs: Vec<(u8, u64, i64)>,
    keep_ids: Vec<u8>,
    budget: u64,
    now_unix_secs: i64,
    max_age_secs: i64,
    has_envrc: bool,
    has_devenv: bool,
    has_flake: bool,
    share_net: bool,
    workdir: String,
    extra_ro_binds: Vec<String>,
    run_cmd: String,
    oidc_token: String,
    credential: String,
    host_env: Vec<(String, String)>,
    extra_env: Vec<(String, String)>,
    job_env: Vec<(String, String)>,
    raw_log: Vec<u8>,
    max_tail: u16,
}

fuzz_target!(|input: CacheExecFuzzInput| {
    // 1. Containment checks
    let root_refs: Vec<&str> = input.root_parts.iter().map(String::as_str).collect();
    let target_refs: Vec<&str> = input.target_parts.iter().map(String::as_str).collect();
    if check_resolved_containment(&root_refs, &target_refs) {
        assert!(!root_refs.is_empty());
        assert!(target_refs.len() > root_refs.len());
        assert_eq!(&target_refs[..root_refs.len()], root_refs.as_slice());
        assert!(target_refs.iter().all(|c| !matches!(*c, "" | "." | "..")));
    }

    // 2. Eviction planner & stale eviction invariants
    let entries: Vec<ScopeUsage> = input
        .usage_specs
        .iter()
        .take(16)
        .map(|&(id, bytes, last_used)| ScopeUsage {
            scope: CacheScope::new("acme", &format!("r{}", id % 8)).expect("valid scope"),
            bytes,
            last_used_unix_secs: last_used,
        })
        .collect();
    let keep: Vec<CacheScope> = input
        .keep_ids
        .iter()
        .take(8)
        .map(|&id| CacheScope::new("acme", &format!("r{}", id % 8)).expect("valid scope"))
        .collect();
    let keep_set: BTreeSet<&CacheScope> = keep.iter().collect();

    let evicted = plan_evictions(&entries, &keep, input.budget);
    for scope in &evicted {
        assert!(!keep_set.contains(scope));
    }

    let stale = plan_stale_evictions(&entries, &keep, input.now_unix_secs, input.max_age_secs);
    let mut latest_by_scope: BTreeMap<CacheScope, i64> = BTreeMap::new();
    for e in &entries {
        latest_by_scope
            .entry(e.scope.clone())
            .and_modify(|t| *t = (*t).max(e.last_used_unix_secs))
            .or_insert(e.last_used_unix_secs);
    }
    let stale_set: BTreeSet<&CacheScope> = stale.iter().collect();
    assert_eq!(stale_set.len(), stale.len());
    for (scope, &last_used) in &latest_by_scope {
        let should_evict = !keep_set.contains(scope)
            && input.now_unix_secs.saturating_sub(last_used) > input.max_age_secs;
        assert_eq!(stale_set.contains(scope), should_evict);
    }
    for pair in stale.windows(2) {
        let ka = (latest_by_scope[&pair[0]], &pair[0]);
        let kb = (latest_by_scope[&pair[1]], &pair[1]);
        assert!(ka < kb);
    }

    // 3. RepoEnv + job env scrubbing + execution command + git fetch env
    let repo_env = detect_repo_env(RepoRootFiles {
        has_envrc: input.has_envrc,
        has_devenv_nix: input.has_devenv,
        has_flake_nix: input.has_flake,
    });
    if input.has_envrc {
        assert_eq!(repo_env, RepoEnv::Direnv);
    }

    let host: BTreeMap<String, String> = input.host_env.into_iter().take(16).collect();
    let mut extra: BTreeMap<String, String> = input.extra_env.into_iter().take(16).collect();
    extra.insert("HOME".to_owned(), "/work/job/home".to_owned());
    extra.insert("TMPDIR".to_owned(), "/work/job/tmp".to_owned());

    let mut job_env_in: BTreeMap<String, String> = input.job_env.into_iter().take(16).collect();
    job_env_in.insert("LD_PRELOAD".to_owned(), "/evil/lib.so".to_owned());
    job_env_in.insert("PATH".to_owned(), "/evil/bin".to_owned());
    job_env_in.insert("HOME".to_owned(), "/evil/home".to_owned());
    job_env_in.insert("TMPDIR".to_owned(), "/evil/tmp".to_owned());
    job_env_in.insert("GIT_CONFIG_COUNT".to_owned(), "1".to_owned());
    job_env_in.insert("ENV".to_owned(), "/evil/sh".to_owned());
    job_env_in.insert("BASH_ENV".to_owned(), "/evil/bash".to_owned());
    job_env_in.insert("BERRIT_OIDC_TOKEN".to_owned(), "forged-jwt".to_owned());
    job_env_in.insert("BERRIT_SERVICE".to_owned(), "api".to_owned());

    let job = Job {
        id: 1,
        repo: CacheScope::new("acme", "web").expect("valid scope"),
        remote: "https://app.berrit.dev/git/acme/web".to_owned(),
        fetch: "refs/heads/main".to_owned(),
        credential: Zeroizing::new(input.credential.clone()),
        commit: "0123456789abcdef0123456789abcdef01234567"
            .parse()
            .expect("valid sha1"),
        check: "ci".to_owned(),
        run: input.run_cmd.clone(),
        trigger: Trigger::Push,
        timeout: 60,
        change: 1,
        target: "main".to_owned(),
        labels: BTreeSet::new(),
        cache: CacheSpec {
            scope: CacheScope::new("acme", "web").expect("valid scope"),
            paths: Vec::new(),
        },
        env: job_env_in,
        oidc_token: Zeroizing::new(input.oidc_token.clone()),
    };
    let job_env = build_job_env(&host, &extra, &job);
    assert_eq!(
        job_env.get("BERRIT_OIDC_TOKEN").map(String::as_str),
        Some(input.oidc_token.as_str())
    );
    assert_eq!(
        job_env.get("HOME").map(String::as_str),
        Some("/work/job/home")
    );
    assert_eq!(
        job_env.get("TMPDIR").map(String::as_str),
        Some("/work/job/tmp")
    );
    if !extra.contains_key("LD_PRELOAD") {
        assert!(!job_env.contains_key("LD_PRELOAD"));
    }
    for k in job_env.keys() {
        assert!(!k.is_empty() && !k.contains('=') && !k.contains('\0'));
        let expected_source = BASE_ENV_ALLOWLIST.contains(&k.as_str())
            || extra.contains_key(k)
            || k == "BERRIT_OIDC_TOKEN"
            || (k.starts_with("BERRIT_") && k.len() > "BERRIT_".len());
        assert!(expected_source, "unexpected key {k:?}");
    }

    // Valid workdir execution command
    if !input.oidc_token.contains('\0') {
        let bwrap_cmd = build_execution_command(
            &IsolationMode::Bubblewrap(BubblewrapConfig {
                share_net: input.share_net,
                ..BubblewrapConfig::default()
            }),
            repo_env,
            "/work/job",
            &input.run_cmd,
            &job_env,
        )
        .expect("valid bwrap command");
        assert_eq!(bwrap_cmd.program, "bwrap");
        assert!(bwrap_cmd.env.is_empty());
        let sep = bwrap_cmd
            .args
            .iter()
            .position(|a| a == "--")
            .expect("bwrap separator");
        assert!(
            !bwrap_cmd.args[..sep]
                .iter()
                .any(|a| a == "--clearenv" || a == "--setenv")
        );
        if input.run_cmd != "--clearenv" && input.run_cmd != "--setenv" {
            assert!(
                !bwrap_cmd
                    .args
                    .iter()
                    .any(|a| a == "--clearenv" || a == "--setenv")
            );
        }
        let fd_args = bwrap_cmd
            .bwrap_fd_args
            .as_deref()
            .expect("bwrap_fd_args must be Some for Bubblewrap");
        assert_eq!(split_nul_args(fd_args), expected_bwrap_fd_args(&job_env));
        assert_eq!(
            bwrap_cmd.args.last().map(String::as_str),
            Some(input.run_cmd.as_str())
        );

        let direct_cmd = build_execution_command(
            &IsolationMode::ProcessGroup,
            repo_env,
            "/work/job",
            &input.run_cmd,
            &job_env,
        )
        .expect("valid direct command");
        assert_eq!(direct_cmd.env, job_env);
        assert!(direct_cmd.bwrap_fd_args.is_none());
    }

    // Secret-leak invariance for both ProcessGroup and Bubblewrap (argv + Debug)
    let safe_oidc_suffix: String = input.oidc_token.chars().filter(|&c| c != '\0').collect();
    let safe_cred_suffix: String = input.credential.chars().filter(|&c| c != '\0').collect();
    let tagged_oidc = format!("eyJ_berrit_fuzz_oidc_{safe_oidc_suffix}");
    let tagged_cred = format!("berrit_fuzz_cred_{safe_cred_suffix}");
    let inputs_contain = |needle: &str| {
        input.run_cmd.contains(needle)
            || host
                .iter()
                .any(|(k, v)| k.contains(needle) || v.contains(needle))
            || extra
                .iter()
                .any(|(k, v)| k.contains(needle) || v.contains(needle))
            || job
                .env
                .iter()
                .any(|(k, v)| k.contains(needle) || v.contains(needle))
    };
    if !inputs_contain(&tagged_oidc) && !inputs_contain(&tagged_cred) {
        let mut tagged_job = job.clone();
        tagged_job.oidc_token = Zeroizing::new(tagged_oidc.clone());
        tagged_job.credential = Zeroizing::new(tagged_cred.clone());
        let tagged_env = build_job_env(&host, &extra, &tagged_job);

        let bwrap_tagged = build_execution_command(
            &IsolationMode::Bubblewrap(BubblewrapConfig {
                share_net: input.share_net,
                ..BubblewrapConfig::default()
            }),
            repo_env,
            "/work/job",
            &input.run_cmd,
            &tagged_env,
        )
        .expect("valid tagged bwrap command");
        assert!(bwrap_tagged.env.is_empty());
        assert!(
            bwrap_tagged
                .args
                .iter()
                .all(|a| !a.contains(&tagged_oidc) && !a.contains(&tagged_cred))
        );
        let tagged_fd_args = bwrap_tagged
            .bwrap_fd_args
            .as_deref()
            .expect("tagged bwrap_fd_args");
        assert_eq!(
            split_nul_args(tagged_fd_args),
            expected_bwrap_fd_args(&tagged_env)
        );
        let bwrap_dbg = format!("{bwrap_tagged:?}");
        assert!(!bwrap_dbg.contains(&tagged_oidc));
        assert!(!bwrap_dbg.contains(&tagged_cred));
        assert!(bwrap_dbg.contains("bwrap_fd_args: Some(\"<redacted>\")"));

        let direct_tagged = build_execution_command(
            &IsolationMode::ProcessGroup,
            repo_env,
            "/work/job",
            &input.run_cmd,
            &tagged_env,
        )
        .expect("valid tagged direct command");
        assert_eq!(direct_tagged.env, tagged_env);
        assert!(direct_tagged.bwrap_fd_args.is_none());
        assert!(
            direct_tagged
                .args
                .iter()
                .all(|a| !a.contains(&tagged_oidc) && !a.contains(&tagged_cred))
        );
        let direct_dbg = format!("{direct_tagged:?}");
        assert!(!direct_dbg.contains(&tagged_oidc));
        assert!(!direct_dbg.contains(&tagged_cred));
        assert!(direct_dbg.contains("\"BERRIT_OIDC_TOKEN\": \"<redacted>\""));
    }

    // Adversarial workdir & extra_ro_binds paths
    let ro_binds: Vec<String> = input.extra_ro_binds.into_iter().take(8).collect();
    if let Ok(cmd) = build_execution_command(
        &IsolationMode::Bubblewrap(BubblewrapConfig {
            extra_ro_binds: ro_binds.clone(),
            share_net: input.share_net,
            ..BubblewrapConfig::default()
        }),
        repo_env,
        &input.workdir,
        &input.run_cmd,
        &job_env,
    ) {
        assert!(input.workdir.starts_with('/'));
        assert!(!input.workdir.contains('\0'));
        assert!(!input.workdir.split('/').any(|s| s == ".."));
        for p in &ro_binds {
            assert!(p.starts_with('/'));
            assert!(!p.contains('\0'));
            assert!(!p.split('/').any(|s| s == ".."));
        }
        assert!(cmd.env.is_empty());
        let sep = cmd
            .args
            .iter()
            .position(|a| a == "--")
            .expect("bwrap separator");
        assert!(
            !cmd.args[..sep]
                .iter()
                .any(|a| a == "--clearenv" || a == "--setenv")
        );
        let fd_args = cmd.bwrap_fd_args.as_deref().expect("bwrap_fd_args");
        assert_eq!(split_nul_args(fd_args), expected_bwrap_fd_args(&job_env));
    }

    // Hardened git fetch env
    let cred_valid = !input.credential.is_empty()
        && !input
            .credential
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control() || c.is_control());
    match build_git_fetch_env(&input.credential) {
        Ok(git_env) => {
            assert!(cred_valid);
            assert_eq!(
                git_env.get("GIT_CONFIG_NOSYSTEM").map(String::as_str),
                Some("1")
            );
            assert_eq!(
                git_env.get("GIT_CONFIG_GLOBAL").map(String::as_str),
                Some("/dev/null")
            );
            assert_eq!(
                git_env.get("GIT_TERMINAL_PROMPT").map(String::as_str),
                Some("0")
            );
            assert_eq!(
                git_env.get("GIT_CONFIG_COUNT").map(String::as_str),
                Some("2")
            );
            assert_eq!(
                git_env.get("GIT_CONFIG_VALUE_1").map(String::as_str),
                Some("false")
            );
        }
        Err(_) => assert!(!cred_valid),
    }

    // 4. UTF-8 tail bounding
    let max_tail = usize::from(input.max_tail);
    let tail = utf8_tail_bounded(&input.raw_log, max_tail);
    assert!(tail.len() <= max_tail);
});
