//! Pure domain logic for platform completion features:
//! 1. Git LFS path validation & RFC3339 lock timestamps.
//! 2. Runner executor classification and job/runner executor compatibility.
//! 3. Built-in runner autoscaler decision engine.
//! 4. Shared cross-runner Docker/OCI layer cache digest validation & eviction planning.

use serde::{Deserialize, Serialize};

/// Executors a runner can use: `docker` and `podman` run steps in containers through a
/// Docker-compatible command line; `shell` (alias `native`) runs them on the runner's host.
pub const VALID_EXECUTORS: &[&str] = &["docker", "podman", "shell", "native"];

pub fn normalize_executor(raw: &str) -> Result<String, String> {
    let e = raw.trim().to_ascii_lowercase();
    if VALID_EXECUTORS.contains(&e.as_str()) {
        Ok(e)
    } else {
        Err(format!(
            "unsupported runner executor {raw:?}; expected one of: {}",
            VALID_EXECUTORS.join(", ")
        ))
    }
}

pub fn executor_requires_container_image(executor: &str) -> bool {
    !matches!(executor, "shell" | "native")
}

/// Checks whether a runner with `runner_exec` can run a job requesting `job_exec`.
///
/// Jobs without `executor:` and jobs asking for `docker` or `podman` need a container
/// runner (either CLI works); `shell` and `native` jobs need a host runner.
pub fn runner_matches_executor(runner_exec: &str, job_exec: Option<&str>) -> bool {
    let container = |e: &str| matches!(e, "docker" | "podman");
    let r = runner_exec.trim().to_ascii_lowercase();
    match job_exec.map(|s| s.trim().to_ascii_lowercase()) {
        None => container(&r),
        Some(j) if container(&j) => container(&r),
        Some(_) => matches!(r.as_str(), "shell" | "native"),
    }
}

/// Formats a Unix millisecond timestamp as RFC 3339 UTC for the Git LFS Locking API.
pub fn format_rfc3339(millis: i64) -> String {
    let secs = millis.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    // Howard Hinnant civil-from-days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Validates a repository path for Git LFS locking.
pub fn valid_lfs_lock_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("lock path must be 1-512 characters".into());
    }
    if trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err("lock path must be a relative path".into());
    }
    if trimmed
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err("lock path must not contain traversal or empty segments".into());
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerAutoscaleDecision {
    pub action: String,
    pub previous_desired: i64,
    pub new_desired: i64,
    pub delta: i64,
    pub reason: String,
}

/// Evaluates how many managed runners a built-in autoscaler policy should maintain right now.
pub fn evaluate_runner_autoscale(
    queued_matching_jobs: usize,
    active_managed_runners: i64,
    min_runners: i64,
    max_runners: i64,
    target_jobs_per_runner: i64,
    in_cooldown: bool,
    idle_managed_candidates: i64,
) -> RunnerAutoscaleDecision {
    let min_r = min_runners.max(0);
    let max_r = max_runners.max(min_r);
    let target = target_jobs_per_runner.max(1);
    // Busy runners are already taken: queued jobs need runners on top of them.
    let busy = (active_managed_runners - idle_managed_candidates.max(0)).max(0);
    let for_queue = (queued_matching_jobs as i64 + target - 1) / target;
    let needed = (busy + for_queue).clamp(min_r, max_r);

    if needed > active_managed_runners {
        return RunnerAutoscaleDecision {
            action: "scale_up".into(),
            previous_desired: active_managed_runners,
            new_desired: needed,
            delta: needed - active_managed_runners,
            reason: format!(
                "{queued_matching_jobs} matching queued job(s) require {needed} managed runner(s)"
            ),
        };
    }

    if needed < active_managed_runners {
        if in_cooldown {
            return RunnerAutoscaleDecision {
                action: "hold".into(),
                previous_desired: active_managed_runners,
                new_desired: active_managed_runners,
                delta: 0,
                reason: "scale-down skipped while policy is within cooldown window".into(),
            };
        }
        let reducible = (active_managed_runners - needed).min(idle_managed_candidates.max(0));
        if reducible > 0 {
            let new_desired = active_managed_runners - reducible;
            return RunnerAutoscaleDecision {
                action: "scale_down".into(),
                previous_desired: active_managed_runners,
                new_desired,
                delta: -reducible,
                reason: format!(
                    "queue drained to {queued_matching_jobs}; reclaiming {reducible} idle managed runner(s)"
                ),
            };
        }
    }

    RunnerAutoscaleDecision {
        action: "noop".into(),
        previous_desired: active_managed_runners,
        new_desired: active_managed_runners,
        delta: 0,
        reason: "runner capacity matches queue demand".into(),
    }
}

pub fn valid_layer_digest(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executor_matching_and_autoscale_decisions_work() {
        assert!(runner_matches_executor("docker", None));
        assert!(runner_matches_executor("podman", None));
        assert!(runner_matches_executor("podman", Some("docker")));
        assert!(normalize_executor("firecracker").is_err());
        assert!(!runner_matches_executor("shell", None));
        assert!(runner_matches_executor("shell", Some("shell")));
        assert!(runner_matches_executor("native", Some("shell")));
        assert!(!runner_matches_executor("docker", Some("shell")));
        assert!(!runner_matches_executor("shell", Some("docker")));

        let up = evaluate_runner_autoscale(5, 1, 0, 8, 2, false, 1);
        assert_eq!(up.action, "scale_up");
        assert_eq!(up.new_desired, 3);
        assert_eq!(up.delta, 2);

        // Two busy runners do not serve a third queued job: start another one.
        let busy = evaluate_runner_autoscale(1, 2, 0, 8, 1, false, 0);
        assert_eq!(busy.action, "scale_up");
        assert_eq!(busy.new_desired, 3);
        // But never beyond the maximum.
        let capped = evaluate_runner_autoscale(4, 2, 0, 3, 1, false, 0);
        assert_eq!(capped.new_desired, 3);

        let hold = evaluate_runner_autoscale(0, 3, 1, 8, 1, true, 2);
        assert_eq!(hold.action, "hold");
        assert_eq!(hold.delta, 0);

        let down = evaluate_runner_autoscale(0, 3, 1, 8, 1, false, 2);
        assert_eq!(down.action, "scale_down");
        assert_eq!(down.new_desired, 1);
        assert_eq!(down.delta, -2);

        assert!(valid_layer_digest(&format!("sha256:{}", "a".repeat(64))));
        assert!(!valid_layer_digest("md5:1234"));
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            valid_lfs_lock_path("assets/models/hero.blend").unwrap(),
            "assets/models/hero.blend"
        );
        assert!(valid_lfs_lock_path("../secret").is_err());
    }
}
