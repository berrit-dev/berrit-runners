//! Pure workspace cache path-containment checks and disk-budget eviction planning (zero IO).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::protocol::{CacheScope, RepoPath};

/// Default stale cache threshold (30 days, matching Berrit's `placing::KEPT`).
pub const STALE_CACHE_SECS: i64 = 30 * 24 * 60 * 60;

/// Disk usage metadata for one cached repository scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeUsage {
    pub scope: CacheScope,
    pub bytes: u64,
    pub last_used_unix_secs: i64,
}

fn is_valid_resolved_component(comp: &str, idx: usize) -> bool {
    if comp == "/" {
        return idx == 0;
    }
    if comp.is_empty() || comp == "." || comp == ".." {
        return false;
    }
    let bytes = comp.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'/' | b'\\' | b'\0') {
            return false;
        }
        i += 1;
    }
    true
}

/// Checks whether a canonically resolved `target_components` path lies **strictly inside**
/// `root_components`, with no empty, `.`, `..`, backslash, NUL, or interior-slash components.
///
/// Returning `false` when `target_components == root_components` ensures a symlink pointing back
/// to the checkout root cannot be saved or overwritten as a cached subdirectory.
#[must_use]
pub fn check_resolved_containment(root_components: &[&str], target_components: &[&str]) -> bool {
    if root_components.is_empty() || target_components.len() <= root_components.len() {
        return false;
    }
    if !root_components
        .iter()
        .enumerate()
        .all(|(i, c)| is_valid_resolved_component(c, i))
    {
        return false;
    }
    if !target_components
        .iter()
        .enumerate()
        .all(|(i, c)| is_valid_resolved_component(c, i))
    {
        return false;
    }
    target_components[..root_components.len()] == *root_components
}

/// Pure component-level containment check over [`std::path::Path`] values (performs zero syscalls).
///
/// Explicitly inspects raw path segments before [`Path::components`] normalization so any `.`
/// (including interior `/a/./b`), `..`, or NUL byte is rejected, and requires `target` to be
/// strictly deeper than `root` under the exact same prefix components.
#[must_use]
pub fn check_path_containment(root: &Path, target: &Path) -> bool {
    let has_raw_dot_or_nul = |path: &Path| {
        let bytes = path.as_os_str().as_encoded_bytes();
        bytes.contains(&b'\0')
            || bytes
                .split(|&b| b == b'/')
                .any(|seg| seg == b"." || seg == b"..")
    };
    if has_raw_dot_or_nul(root) || has_raw_dot_or_nul(target) {
        return false;
    }
    let root_comps: Vec<Component<'_>> = root.components().collect();
    let target_comps: Vec<Component<'_>> = target.components().collect();
    if root_comps.is_empty() || target_comps.len() <= root_comps.len() {
        return false;
    }
    let has_traversal = |c: &Component<'_>| matches!(c, Component::CurDir | Component::ParentDir);
    if root_comps.iter().any(has_traversal) || target_comps.iter().any(has_traversal) {
        return false;
    }
    target_comps[..root_comps.len()] == root_comps[..]
}

/// Returns the isolated scope root `<base>/<org>/<repo>` for `scope`.
#[must_use]
pub fn scope_root_dir(base: &Path, scope: &CacheScope) -> PathBuf {
    base.join(scope.org()).join(scope.repo())
}

/// Returns the isolated bare git object cache directory `<base>/<org>/<repo>/repo.git`.
#[must_use]
pub fn scope_git_dir(base: &Path, scope: &CacheScope) -> PathBuf {
    scope_root_dir(base, scope).join("repo.git")
}

/// Returns the isolated workspace cache root `<base>/<org>/<repo>/cache`.
#[must_use]
pub fn scope_cache_dir(base: &Path, scope: &CacheScope) -> PathBuf {
    scope_root_dir(base, scope).join("cache")
}

/// Safely joins a validated [`RepoPath`] beneath a scope's cache directory.
#[must_use]
pub fn scope_cached_entry_path(base: &Path, scope: &CacheScope, path: &RepoPath) -> PathBuf {
    let mut out = scope_cache_dir(base, scope);
    for seg in path.segments() {
        out.push(seg);
    }
    out
}

/// Safely joins a validated [`RepoPath`] beneath a job's checkout root directory.
#[must_use]
pub fn checkout_entry_path(checkout_root: &Path, path: &RepoPath) -> PathBuf {
    let mut out = checkout_root.to_path_buf();
    for seg in path.segments() {
        out.push(seg);
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct EvictionCandidate {
    rank: usize,
    bytes: u128,
    last_used: i64,
    kept: bool,
}

/// Allocation-free core eviction selection over unique scopes pre-sorted lexicographically
/// (`rank = 0..n`).
///
/// Writes the indices of evicted scopes into `evicted_out` in exact eviction order (oldest-used
/// non-`kept` scopes first, breaking ties by `rank`), stopping as soon as remaining bytes fit
/// within `budget_bytes`, and returns the number of evicted scopes written.
fn select_evictions_into(
    candidates: &[EvictionCandidate],
    budget_bytes: u64,
    order_scratch: &mut [usize],
    evicted_out: &mut [usize],
) -> usize {
    let mut remaining: u128 = 0;
    let mut scan = 0;
    while scan < candidates.len() {
        remaining += candidates[scan].bytes;
        scan += 1;
    }
    let budget = u128::from(budget_bytes);
    if remaining <= budget {
        return 0;
    }

    let mut order_len = 0;
    scan = 0;
    while scan < candidates.len() {
        if !candidates[scan].kept {
            order_scratch[order_len] = scan;
            order_len += 1;
        }
        scan += 1;
    }

    let mut sort_idx = 1;
    while sort_idx < order_len {
        let mut pos = sort_idx;
        while pos > 0 {
            let cur = candidates[order_scratch[pos]];
            let prev = candidates[order_scratch[pos - 1]];
            let cur_before_prev = cur.last_used < prev.last_used
                || (cur.last_used == prev.last_used && cur.rank < prev.rank);
            if cur_before_prev {
                order_scratch.swap(pos - 1, pos);
                pos -= 1;
            } else {
                break;
            }
        }
        sort_idx += 1;
    }

    let mut evicted_len = 0;
    scan = 0;
    while scan < order_len {
        if remaining <= budget {
            break;
        }
        let idx = order_scratch[scan];
        remaining -= candidates[idx].bytes;
        evicted_out[evicted_len] = idx;
        evicted_len += 1;
        scan += 1;
    }
    evicted_len
}

/// Plans cache scope evictions to stay within `budget_bytes`.
///
/// Guarantees:
/// - Evicts nothing when total bytes across all scopes is `<= budget_bytes`.
/// - Never evicts any scope listed in `keep`.
/// - Evicts oldest-used non-`keep` scopes first, with deterministic lexicographical tie-breaking
///   by scope name, stopping as soon as remaining bytes fit within `budget_bytes`.
/// - Sums byte sizes in `u128` so total usage can never overflow.
#[must_use]
pub fn plan_evictions(
    entries: &[ScopeUsage],
    keep: &[CacheScope],
    budget_bytes: u64,
) -> Vec<CacheScope> {
    // Aggregate by unique scope in lexicographical order (defensive against duplicate inputs).
    let mut aggregated: BTreeMap<CacheScope, (u128, i64)> = BTreeMap::new();
    for entry in entries {
        aggregated
            .entry(entry.scope.clone())
            .and_modify(|(bytes, last_used)| {
                *bytes += u128::from(entry.bytes);
                if entry.last_used_unix_secs > *last_used {
                    *last_used = entry.last_used_unix_secs;
                }
            })
            .or_insert((u128::from(entry.bytes), entry.last_used_unix_secs));
    }

    let keep_set: BTreeSet<&CacheScope> = keep.iter().collect();
    let scopes: Vec<CacheScope> = aggregated.keys().cloned().collect();
    let candidates: Vec<EvictionCandidate> = aggregated
        .iter()
        .enumerate()
        .map(|(rank, (scope, &(bytes, last_used)))| EvictionCandidate {
            rank,
            bytes,
            last_used,
            kept: keep_set.contains(scope),
        })
        .collect();

    let mut order_scratch = vec![0usize; candidates.len()];
    let mut evicted_indices = vec![0usize; candidates.len()];
    let count = select_evictions_into(
        &candidates,
        budget_bytes,
        &mut order_scratch,
        &mut evicted_indices,
    );
    evicted_indices[..count]
        .iter()
        .map(|&idx| scopes[idx].clone())
        .collect()
}

/// Returns non-`keep` scopes unused for longer than `max_age_secs` as of `now_unix_secs`,
/// ordered oldest-used first then by scope name.
///
/// Duplicate entries for the same scope are aggregated first using `max(last_used_unix_secs)`
/// (matching [`plan_evictions`]), so an older duplicate entry can never evict a freshly used scope.
#[must_use]
pub fn plan_stale_evictions(
    entries: &[ScopeUsage],
    keep: &[CacheScope],
    now_unix_secs: i64,
    max_age_secs: i64,
) -> Vec<CacheScope> {
    let mut latest_by_scope: BTreeMap<CacheScope, i64> = BTreeMap::new();
    for entry in entries {
        latest_by_scope
            .entry(entry.scope.clone())
            .and_modify(|last_used| {
                if entry.last_used_unix_secs > *last_used {
                    *last_used = entry.last_used_unix_secs;
                }
            })
            .or_insert(entry.last_used_unix_secs);
    }

    let keep_set: BTreeSet<&CacheScope> = keep.iter().collect();
    let mut stale: Vec<(i64, CacheScope)> = latest_by_scope
        .into_iter()
        .filter(|(scope, last_used)| {
            !keep_set.contains(scope) && now_unix_secs.saturating_sub(*last_used) > max_age_secs
        })
        .map(|(scope, last_used)| (last_used, scope))
        .collect();
    stale.sort_by(|(t_a, s_a), (t_b, s_b)| t_a.cmp(t_b).then_with(|| s_a.cmp(s_b)));
    stale.into_iter().map(|(_, s)| s).collect()
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Proves eviction planner invariants over 3 symbolic scopes covering arbitrary small values,
    /// `u64::MAX` overflow-boundary values, arbitrary timestamp orderings, keep flags, and budgets.
    #[kani::proof]
    #[kani::unwind(5)]
    fn plan_evictions_respects_keep_budget_and_order() {
        let pick_bytes = || -> u64 {
            if kani::any() {
                u64::MAX
            } else {
                u64::from(kani::any::<u8>())
            }
        };
        let b0 = pick_bytes();
        let b1 = pick_bytes();
        let b2 = pick_bytes();
        let t0 = i64::from(kani::any::<i8>());
        let t1 = i64::from(kani::any::<i8>());
        let t2 = i64::from(kani::any::<i8>());
        let k0: bool = kani::any();
        let k1: bool = kani::any();
        let k2: bool = kani::any();
        let budget = pick_bytes();

        let candidates = [
            EvictionCandidate {
                rank: 0,
                bytes: u128::from(b0),
                last_used: t0,
                kept: k0,
            },
            EvictionCandidate {
                rank: 1,
                bytes: u128::from(b1),
                last_used: t1,
                kept: k1,
            },
            EvictionCandidate {
                rank: 2,
                bytes: u128::from(b2),
                last_used: t2,
                kept: k2,
            },
        ];

        let mut order_scratch = [0usize; 3];
        let mut evicted_buf = [0usize; 3];
        let evicted_len =
            select_evictions_into(&candidates, budget, &mut order_scratch, &mut evicted_buf);
        let evicted = &evicted_buf[..evicted_len];
        let total = u128::from(b0) + u128::from(b1) + u128::from(b2);

        // 1. Within budget => evict nothing.
        if total <= u128::from(budget) {
            assert!(evicted.is_empty());
        }

        // 2. Never evict any kept scope, and never evict duplicates.
        let mut flags = [false; 3];
        let mut evicted_bytes: u128 = 0;
        let mut i = 0;
        while i < evicted.len() {
            let idx = evicted[i];
            assert!(idx < 3);
            assert!(!candidates[idx].kept);
            assert!(!flags[idx]);
            flags[idx] = true;
            evicted_bytes += candidates[idx].bytes;
            if i > 0 {
                let prev = candidates[evicted[i - 1]];
                let cur = candidates[idx];
                assert!(
                    prev.last_used < cur.last_used
                        || (prev.last_used == cur.last_used && prev.rank < cur.rank)
                );
            }
            i += 1;
        }

        // 3. Remaining usage <= budget unless every non-keep scope was evicted.
        let remaining = total - evicted_bytes;
        let any_evictable_left = (!k0 && !flags[0]) || (!k1 && !flags[1]) || (!k2 && !flags[2]);
        if any_evictable_left {
            assert!(remaining <= u128::from(budget));
        }
    }

    /// Symbolically proves containment invariants over arbitrary 0..=2-byte ASCII target
    /// components under a fixed root, covering `""`, `"."`, `".."`, `"/"`, `"\\"`, `"\0"`,
    /// root equality, sibling prefix collisions, and valid subdirectories.
    #[kani::proof]
    #[kani::unwind(6)]
    fn containment_rejects_escape_and_root_equality() {
        let root = ["/", "jobs"];

        // Root equal to target is always rejected.
        assert!(!check_resolved_containment(&root, &root));
        // Sibling prefix collision rejected.
        assert!(!check_resolved_containment(&root, &["/", "jobs2", "a"]));

        // Arbitrary 0..=2-byte ASCII third component under `root`.
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let len: usize = kani::any();
        kani::assume(b0 < 128 && b1 < 128 && len <= 2);
        let raw = [b0, b1];
        let comp = std::str::from_utf8(&raw[..len]).unwrap();
        let target = ["/", "jobs", comp];

        let accepted = check_resolved_containment(&root, &target);
        let expected_valid = !comp.is_empty()
            && comp != "."
            && comp != ".."
            && !matches!(b0, b'/' | b'\\' | b'\0')
            && (len < 2 || !matches!(b1, b'/' | b'\\' | b'\0'));
        assert!(accepted == expected_valid);
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;

    fn scope(name: &str) -> CacheScope {
        format!("acme/{name}").parse().unwrap()
    }

    #[test]
    fn resolved_containment_checks_components_strictly() {
        let root = ["/", "var", "lib", "runner", "jobs", "42"];
        assert!(check_resolved_containment(
            &root,
            &["/", "var", "lib", "runner", "jobs", "42", "target"]
        ));
        assert!(check_resolved_containment(
            &root,
            &[
                "/",
                "var",
                "lib",
                "runner",
                "jobs",
                "42",
                "web",
                "node_modules"
            ]
        ));
        // Equal to root rejected
        assert!(!check_resolved_containment(&root, &root));
        // Sibling prefix collision rejected
        assert!(!check_resolved_containment(
            &root,
            &["/", "var", "lib", "runner", "jobs", "420", "target"]
        ));
        // Traversal or invalid components rejected
        assert!(!check_resolved_containment(
            &root,
            &["/", "var", "lib", "runner", "jobs", "42", "..", "other"]
        ));
        assert!(!check_resolved_containment(
            &root,
            &["/", "var", "lib", "runner", "jobs", "42", "."]
        ));
        assert!(!check_resolved_containment(
            &root,
            &["/", "var", "lib", "runner", "jobs", "42", "a/b"]
        ));
        assert!(!check_resolved_containment(&[], &["target"]));
    }

    #[test]
    fn path_join_helpers_stay_strictly_contained() {
        let base = Path::new("/var/lib/berrit-runner/scopes");
        let s = scope("web");
        let rp: RepoPath = "web/node_modules".parse().unwrap();
        let cached = scope_cached_entry_path(base, &s, &rp);
        assert!(check_path_containment(&scope_cache_dir(base, &s), &cached));
        assert!(check_path_containment(base, &scope_git_dir(base, &s)));

        let checkout = Path::new("/var/lib/berrit-runner/jobs/99");
        let entry = checkout_entry_path(checkout, &rp);
        assert!(check_path_containment(checkout, &entry));

        // Interior `.` and `..` segments are explicitly rejected prior to Path::components()
        // normalization, while dotfiles like `.cache` remain allowed.
        assert!(!check_path_containment(
            checkout,
            Path::new("/var/lib/berrit-runner/jobs/99/./target")
        ));
        assert!(!check_path_containment(
            checkout,
            Path::new("/var/lib/berrit-runner/jobs/99/target/.")
        ));
        assert!(!check_path_containment(
            Path::new("/var/lib/berrit-runner/./jobs/99"),
            Path::new("/var/lib/berrit-runner/jobs/99/target")
        ));
        assert!(!check_path_containment(
            checkout,
            Path::new("/var/lib/berrit-runner/jobs/99/a/../b")
        ));
        assert!(check_path_containment(
            checkout,
            Path::new("/var/lib/berrit-runner/jobs/99/.cargo")
        ));
    }

    #[test]
    fn plan_stale_evictions_aggregates_duplicates_respects_keep_and_orders_deterministically() {
        let entries = vec![
            // Duplicate scope with stale + fresh entries: max(last_used) = 950 is fresh (age 50 <= 100)
            ScopeUsage {
                scope: scope("mixed-fresh"),
                bytes: 10,
                last_used_unix_secs: 100,
            },
            ScopeUsage {
                scope: scope("mixed-fresh"),
                bytes: 20,
                last_used_unix_secs: 950,
            },
            // Duplicate scope where both entries are stale: max(last_used) = 800 (age 200 > 100)
            ScopeUsage {
                scope: scope("mixed-stale"),
                bytes: 10,
                last_used_unix_secs: 500,
            },
            ScopeUsage {
                scope: scope("mixed-stale"),
                bytes: 10,
                last_used_unix_secs: 800,
            },
            // Exact boundary: age == max_age_secs (1000 - 900 == 100) must NOT be evicted
            ScopeUsage {
                scope: scope("boundary"),
                bytes: 10,
                last_used_unix_secs: 900,
            },
            // Tie on timestamp with `mixed-stale` (800): `alpha` sorts before `mixed-stale`
            ScopeUsage {
                scope: scope("alpha"),
                bytes: 10,
                last_used_unix_secs: 800,
            },
            // Kept scope is never evicted even when ancient
            ScopeUsage {
                scope: scope("kept-ancient"),
                bytes: 10,
                last_used_unix_secs: 0,
            },
        ];

        let evicted = plan_stale_evictions(&entries, &[scope("kept-ancient")], 1000, 100);
        assert_eq!(evicted, vec![scope("alpha"), scope("mixed-stale")]);

        // Extreme i64 saturation does not overflow or panic
        let extreme = vec![ScopeUsage {
            scope: scope("ancient"),
            bytes: 1,
            last_used_unix_secs: i64::MIN,
        }];
        assert_eq!(
            plan_stale_evictions(&extreme, &[], i64::MAX, STALE_CACHE_SECS),
            vec![scope("ancient")]
        );
    }

    #[test]
    fn plan_evictions_orders_oldest_then_lexicographically_and_respects_keep() {
        let entries = vec![
            ScopeUsage {
                scope: scope("zebra"),
                bytes: 40,
                last_used_unix_secs: 10,
            },
            ScopeUsage {
                scope: scope("alpha"),
                bytes: 40,
                last_used_unix_secs: 10,
            },
            ScopeUsage {
                scope: scope("kept"),
                bytes: 50,
                last_used_unix_secs: 1,
            },
            ScopeUsage {
                scope: scope("newest"),
                bytes: 30,
                last_used_unix_secs: 20,
            },
        ];
        // Total = 160, budget = 90 => need to free >= 70.
        // `kept` is protected; `alpha` (t=10) evicted first (remaining 120), then `zebra` (t=10)
        // evicted next (remaining 80 <= 90), `newest` survives!
        let evicted = plan_evictions(&entries, &[scope("kept")], 90);
        assert_eq!(evicted, vec![scope("alpha"), scope("zebra")]);

        // Within budget -> empty
        assert_eq!(plan_evictions(&entries, &[], 160), Vec::new());

        // Overflow-safe u64::MAX sums
        let huge = vec![
            ScopeUsage {
                scope: scope("big-a"),
                bytes: u64::MAX,
                last_used_unix_secs: 1,
            },
            ScopeUsage {
                scope: scope("big-b"),
                bytes: u64::MAX,
                last_used_unix_secs: 2,
            },
        ];
        assert_eq!(plan_evictions(&huge, &[], u64::MAX), vec![scope("big-a")]);
    }

    proptest! {
        #[test]
        fn plan_evictions_satisfies_all_invariants(
            raw_entries in vec((0u8..12, any::<u64>(), -1000i64..1000), 0..16),
            keep_ids in vec(0u8..12, 0..6),
            budget in any::<u64>(),
        ) {
            let entries: Vec<ScopeUsage> = raw_entries
                .into_iter()
                .map(|(i, bytes, t)| ScopeUsage {
                    scope: scope(&format!("repo-{i:02}")),
                    bytes,
                    last_used_unix_secs: t,
                })
                .collect();
            let keep: Vec<CacheScope> = keep_ids
                .into_iter()
                .map(|i| scope(&format!("repo-{i:02}")))
                .collect();
            let keep_set: BTreeSet<&CacheScope> = keep.iter().collect();

            // Aggregate expected map matching planner semantics.
            let mut map: BTreeMap<CacheScope, (u128, i64)> = BTreeMap::new();
            for e in &entries {
                map.entry(e.scope.clone())
                    .and_modify(|(b, t)| {
                        *b += u128::from(e.bytes);
                        *t = (*t).max(e.last_used_unix_secs);
                    })
                    .or_insert((u128::from(e.bytes), e.last_used_unix_secs));
            }
            let total: u128 = map.values().map(|(b, _)| *b).sum();

            let evicted = plan_evictions(&entries, &keep, budget);
            let evicted_set: BTreeSet<&CacheScope> = evicted.iter().collect();
            prop_assert_eq!(evicted_set.len(), evicted.len(), "no duplicate evictions");

            if total <= u128::from(budget) {
                prop_assert!(evicted.is_empty());
            }

            for s in &evicted {
                prop_assert!(!keep_set.contains(s), "never evict kept scope");
                prop_assert!(map.contains_key(s));
            }

            // Evicted list is strictly sorted by (last_used, scope).
            for pair in evicted.windows(2) {
                let ka = (map[&pair[0]].1, &pair[0]);
                let kb = (map[&pair[1]].1, &pair[1]);
                prop_assert!(ka < kb);
            }

            // Every surviving non-keep scope must be >= every evicted scope in (last_used, scope).
            let mut remaining = total;
            for s in &evicted {
                remaining -= map[s].0;
            }
            let survivors: Vec<&CacheScope> = map
                .keys()
                .filter(|s| !keep_set.contains(s) && !evicted_set.contains(s))
                .collect();
            if !survivors.is_empty() {
                prop_assert!(remaining <= u128::from(budget));
                if let Some(last_evicted) = evicted.last() {
                    let k_last = (map[last_evicted].1, last_evicted);
                    for surv in survivors {
                        let k_surv = (map[surv].1, surv);
                        prop_assert!(k_last < k_surv);
                    }
                }
            }
        }

        #[test]
        fn plan_stale_evictions_aggregates_max_timestamp_and_orders_strictly(
            raw_entries in vec((0u8..8, any::<u64>(), -2000i64..2000), 0..24),
            keep_ids in vec(0u8..8, 0..4),
            now_unix_secs in -2000i64..4000,
            max_age_secs in 0i64..3000,
        ) {
            let entries: Vec<ScopeUsage> = raw_entries
                .into_iter()
                .map(|(i, bytes, t)| ScopeUsage {
                    scope: scope(&format!("repo-{i:02}")),
                    bytes,
                    last_used_unix_secs: t,
                })
                .collect();
            let keep: Vec<CacheScope> = keep_ids
                .into_iter()
                .map(|i| scope(&format!("repo-{i:02}")))
                .collect();
            let keep_set: BTreeSet<&CacheScope> = keep.iter().collect();

            // Reference aggregation: max(last_used_unix_secs) per unique scope.
            let mut latest: BTreeMap<CacheScope, i64> = BTreeMap::new();
            for e in &entries {
                latest
                    .entry(e.scope.clone())
                    .and_modify(|t| *t = (*t).max(e.last_used_unix_secs))
                    .or_insert(e.last_used_unix_secs);
            }

            let evicted = plan_stale_evictions(&entries, &keep, now_unix_secs, max_age_secs);
            let evicted_set: BTreeSet<&CacheScope> = evicted.iter().collect();
            prop_assert_eq!(evicted_set.len(), evicted.len(), "no duplicate stale evictions");

            for (s, &last_used) in &latest {
                let expected_stale =
                    !keep_set.contains(s) && now_unix_secs.saturating_sub(last_used) > max_age_secs;
                prop_assert_eq!(
                    evicted_set.contains(s),
                    expected_stale,
                    "scope {} mismatch (last_used={}, now={}, max_age={})",
                    s,
                    last_used,
                    now_unix_secs,
                    max_age_secs
                );
            }

            for pair in evicted.windows(2) {
                let ka = (latest[&pair[0]], &pair[0]);
                let kb = (latest[&pair[1]], &pair[1]);
                prop_assert!(ka < kb, "stale evictions must be strictly ordered by (last_used, scope)");
            }
        }
    }
}
