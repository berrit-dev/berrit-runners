//! Fuzz target for `berrit_runner_core::{cache, execution, state}` invariants.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use berrit_runner_core::Zeroizing;
use berrit_runner_core::cache::{
    ScopeUsage, check_resolved_containment, plan_evictions, plan_stale_evictions,
};
use berrit_runner_core::execution::{
    BASE_ENV_ALLOWLIST, BWRAP_GIT_OBJECTS_MOUNT, BWRAP_WORKDIR_MOUNT, BubblewrapConfig,
    IsolationMode, RepoEnv, RepoRootFiles, build_execution_command, build_git_fetch_env,
    build_job_env, detect_repo_env, validate_bwrap_ro_bind,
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
    git_objects_ro_bind: Option<String>,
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

    // Adversarial workdir, git_objects_ro_bind & extra_ro_binds paths
    let is_valid_abs_path = |p: &str| {
        !p.is_empty()
            && !p.bytes().any(|b| b.is_ascii_control())
            && p.strip_prefix('/').is_some_and(|rest| {
                !rest.is_empty() && rest.split('/').all(|seg| !matches!(seg, "" | "." | ".."))
            })
    };
    let is_valid_ro_bind = |p: &str| {
        is_valid_abs_path(p)
            && p != "/proc"
            && !p.starts_with("/proc/")
            && p != "/dev"
            && !p.starts_with("/dev/")
            && p != "/tmp"
            && p != BWRAP_WORKDIR_MOUNT
            && !p.starts_with("/workspace/")
            && p != BWRAP_GIT_OBJECTS_MOUNT
            && !p.starts_with("/run/berrit-git-objects/")
            && p != "/nix/store"
            && !p.starts_with("/nix/store/")
            && p != "/nix/var/nix/daemon-socket"
            && !p.starts_with("/nix/var/nix/daemon-socket/")
    };
    let ro_binds: Vec<String> = input.extra_ro_binds.into_iter().take(8).collect();
    for p in &ro_binds {
        assert_eq!(validate_bwrap_ro_bind(p).is_ok(), is_valid_ro_bind(p));
    }
    if let Ok(cmd) = build_execution_command(
        &IsolationMode::Bubblewrap(BubblewrapConfig {
            extra_ro_binds: ro_binds.clone(),
            git_objects_ro_bind: input.git_objects_ro_bind.clone(),
            share_net: input.share_net,
            ..BubblewrapConfig::default()
        }),
        repo_env,
        &input.workdir,
        &input.run_cmd,
        &job_env,
    ) {
        assert!(is_valid_abs_path(&input.workdir));
        if let Some(ref src) = input.git_objects_ro_bind {
            assert!(is_valid_abs_path(src));
        }
        for p in &ro_binds {
            assert!(is_valid_ro_bind(p));
        }
        assert!(cmd.env.is_empty());
        let sep = cmd
            .args
            .iter()
            .position(|a| a == "--")
            .expect("bwrap separator");
        let bwrap_args = &cmd.args[..sep];
        assert!(
            !bwrap_args
                .iter()
                .any(|a| a == "--clearenv" || a == "--setenv")
        );
        let proc_idx = bwrap_args
            .windows(2)
            .position(|w| w[0] == "--proc" && w[1] == "/proc")
            .expect("--proc /proc");
        let dev_idx = bwrap_args
            .windows(2)
            .position(|w| w[0] == "--dev" && w[1] == "/dev")
            .expect("--dev /dev");
        let tmp_idx = bwrap_args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == "/tmp")
            .expect("--tmpfs /tmp");
        let nix_store_idx = bwrap_args
            .windows(3)
            .rposition(|w| w[0] == "--ro-bind" && w[1] == "/nix/store" && w[2] == "/nix/store")
            .expect("--ro-bind /nix/store /nix/store");
        let workdir_idx = bwrap_args
            .windows(3)
            .rposition(|w| w[0] == "--bind" && w[1] == input.workdir && w[2] == BWRAP_WORKDIR_MOUNT)
            .expect("--bind <workdir> /workspace");
        let chdir_idx = bwrap_args
            .windows(2)
            .rposition(|w| w[0] == "--chdir" && w[1] == BWRAP_WORKDIR_MOUNT)
            .expect("--chdir /workspace");
        assert!(proc_idx < dev_idx && dev_idx < tmp_idx);
        assert!(tmp_idx < nix_store_idx && nix_store_idx < workdir_idx && workdir_idx < chdir_idx);
        let git_obj_idx = input.git_objects_ro_bind.as_deref().map(|src| {
            let idx = bwrap_args
                .windows(3)
                .position(|w| w[0] == "--ro-bind" && w[1] == src && w[2] == BWRAP_GIT_OBJECTS_MOUNT)
                .expect("--ro-bind <git_objects> /run/berrit-git-objects");
            assert!(tmp_idx < idx && idx < nix_store_idx);
            idx
        });
        for p in &ro_binds {
            let idx = bwrap_args
                .windows(3)
                .position(|w| w[0] == "--ro-bind" && w[1] == *p && w[2] == *p)
                .expect("extra_ro_bind present");
            if p.starts_with("/tmp/") {
                assert!(tmp_idx < idx && idx < nix_store_idx);
                if let Some(gi) = git_obj_idx {
                    assert!(idx < gi);
                }
            } else {
                assert!(idx < proc_idx);
            }
        }
        let fd_args = cmd.bwrap_fd_args.as_deref().expect("bwrap_fd_args");
        assert_eq!(split_nul_args(fd_args), expected_bwrap_fd_args(&job_env));
    }

    // Explicitly verify root/dot/reserved mountpoints are always rejected.
    for bad_workdir in ["/", "/.", "///", "/tmp/\nbad"] {
        assert!(
            build_execution_command(
                &IsolationMode::Bubblewrap(BubblewrapConfig::default()),
                repo_env,
                bad_workdir,
                &input.run_cmd,
                &BTreeMap::new(),
            )
            .is_err()
        );
    }
    for reserved in [
        "/",
        "/proc",
        "/dev",
        "/dev/shm",
        "/tmp",
        BWRAP_WORKDIR_MOUNT,
        "/workspace/sub",
        BWRAP_GIT_OBJECTS_MOUNT,
        "/run/berrit-git-objects/sub",
        "/nix/store",
        "/nix/var/nix/daemon-socket",
    ] {
        assert!(validate_bwrap_ro_bind(reserved).is_err());
        assert!(
            build_execution_command(
                &IsolationMode::Bubblewrap(BubblewrapConfig {
                    extra_ro_binds: vec![reserved.to_owned()],
                    ..BubblewrapConfig::default()
                }),
                repo_env,
                "/work/job",
                &input.run_cmd,
                &BTreeMap::new(),
            )
            .is_err()
        );
    }
    for host_objects in [
        "/workspace/state/scopes/acme/web/repo-sha1.git/objects",
        "/dev/shm/state/scopes/acme/web/repo-sha1.git/objects",
    ] {
        let cmd = build_execution_command(
            &IsolationMode::Bubblewrap(BubblewrapConfig {
                git_objects_ro_bind: Some(host_objects.to_owned()),
                ..BubblewrapConfig::default()
            }),
            repo_env,
            "/workspace/state/work/job-1/repo",
            &input.run_cmd,
            &BTreeMap::new(),
        )
        .expect("canonical host git_objects_ro_bind under reserved sandbox prefix must succeed");
        assert!(cmd.args.windows(3).any(|w| {
            w[0] == "--ro-bind" && w[1] == host_objects && w[2] == BWRAP_GIT_OBJECTS_MOUNT
        }));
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
