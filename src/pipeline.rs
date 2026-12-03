//! The pipeline file, `.bytewharf/pipeline.yaml`:
//!
//! ```yaml
//! image: rust:1            # default image for steps (optional)
//! branches: [main, "release/*"]   # push events only run on these (optional; default: all)
//! triggers: [push, pull_request]   # events that start runs (optional; default: all of push,
//!                          # pull_request, merge_queue and webhook; manual runs always work)
//! timeout_minutes: 30      # whole-run limit (optional; default 60, max 360)
//! steps:
//!   - name: test
//!     image: rust:1        # optional if a default image is set
//!     run: |
//!       cargo test
//!     env:                 # plain environment variables (optional)
//!       RUST_BACKTRACE: "1"
//!     secrets: [CRATES_TOKEN]   # project secrets exposed to this step only (optional)
//! ```

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const PIPELINE_PATH: &str = ".bytewharf/pipeline.yaml";
const MAX_STEPS: usize = 50;
const DEFAULT_TIMEOUT: u32 = 60;
const MAX_TIMEOUT: u32 = 360;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPipeline {
    image: Option<String>,
    #[serde(default)]
    branches: Vec<String>,
    triggers: Option<Vec<String>>,
    timeout_minutes: Option<u32>,
    steps: Vec<RawStep>,
}

/// The events a pipeline can name in `triggers`.
pub const TRIGGER_EVENTS: [&str; 4] = ["push", "pull_request", "merge_queue", "webhook"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStep {
    name: String,
    image: Option<String>,
    run: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    secrets: Vec<String>,
}

/// A validated pipeline, stored with each run so later edits do not change it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Pipeline {
    pub branches: Vec<String>,
    /// Events that start runs; empty means all of them.
    #[serde(default)]
    pub triggers: Vec<String>,
    pub timeout_minutes: u32,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    pub name: String,
    pub image: String,
    pub run: String,
    pub env: BTreeMap<String, String>,
    pub secrets: Vec<String>,
}

fn valid_env_name(n: &str) -> bool {
    let mut chars = n.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && n.len() <= 128
}

/// Image references: registry/name[:tag][@digest], no spaces or option-like values.
fn valid_image(i: &str) -> bool {
    !i.is_empty()
        && i.len() <= 255
        && !i.starts_with('-')
        && i.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/:@".contains(c))
}

pub fn parse(source: &str) -> Result<Pipeline, String> {
    let raw: RawPipeline =
        serde_yaml_ng::from_str(source).map_err(|e| format!("invalid pipeline file: {e}"))?;
    if raw.steps.is_empty() {
        return Err("the pipeline has no steps".into());
    }
    if raw.steps.len() > MAX_STEPS {
        return Err(format!("at most {MAX_STEPS} steps are allowed"));
    }
    if raw.triggers.as_ref().is_some_and(Vec::is_empty) {
        return Err("triggers must name at least one event".into());
    }
    let triggers = raw.triggers.unwrap_or_default();
    if let Some(bad) = triggers
        .iter()
        .find(|t| !TRIGGER_EVENTS.contains(&t.as_str()))
    {
        return Err(format!(
            "unknown trigger {bad:?}: use {}",
            TRIGGER_EVENTS.join(", ")
        ));
    }
    let timeout_minutes = raw.timeout_minutes.unwrap_or(DEFAULT_TIMEOUT);
    if timeout_minutes == 0 || timeout_minutes > MAX_TIMEOUT {
        return Err(format!(
            "timeout_minutes must be between 1 and {MAX_TIMEOUT}"
        ));
    }

    let mut steps = Vec::with_capacity(raw.steps.len());
    for (i, s) in raw.steps.into_iter().enumerate() {
        let label = if s.name.trim().is_empty() {
            format!("step {}", i + 1)
        } else {
            format!("step {:?}", s.name)
        };
        if s.name.trim().is_empty() || s.name.len() > 100 {
            return Err(format!("{label}: name must be 1-100 characters"));
        }
        let image = s.image.or_else(|| raw.image.clone()).ok_or_else(|| {
            format!("{label}: no image (set one on the step or at the top of the file)")
        })?;
        if !valid_image(&image) {
            return Err(format!("{label}: {image:?} is not a valid image reference"));
        }
        if s.run.trim().is_empty() {
            return Err(format!("{label}: run must not be empty"));
        }
        for name in s.env.keys().chain(s.secrets.iter()) {
            if !valid_env_name(name) {
                return Err(format!(
                    "{label}: {name:?} is not a valid environment variable name"
                ));
            }
        }
        if let Some(dup) = s.secrets.iter().find(|n| s.env.contains_key(*n)) {
            return Err(format!(
                "{label}: {dup} is both an env variable and a secret"
            ));
        }
        steps.push(Step {
            name: s.name.trim().to_string(),
            image,
            run: s.run,
            env: s.env,
            secrets: s.secrets,
        });
    }
    Ok(Pipeline {
        branches: raw.branches,
        triggers,
        timeout_minutes,
        steps,
    })
}

impl Pipeline {
    /// Whether a push to `branch` should run this pipeline.
    pub fn runs_on_push(&self, branch: &str) -> bool {
        self.runs_on("push")
            && (self.branches.is_empty() || self.branches.iter().any(|p| glob_match(p, branch)))
    }

    /// Whether `event` starts runs. Manual runs always do.
    pub fn runs_on(&self, event: &str) -> bool {
        event == "manual" || self.triggers.is_empty() || self.triggers.iter().any(|t| t == event)
    }
}

/// Matches `*` (any run of characters, including `/`) and literal text.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !text.starts_with(first)
        || !text[first.len()..].ends_with(last)
        || text.len() < first.len() + last.len()
    {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_full_pipeline() {
        let p = parse(
            "image: alpine:3\nbranches: [main, 'release/*']\nsteps:\n  - name: test\n    run: echo hi\n    env: {A: '1'}\n    secrets: [TOKEN]\n  - name: other\n    image: rust:1\n    run: cargo test\n",
        )
        .unwrap();
        assert_eq!(p.timeout_minutes, 60);
        assert_eq!(p.steps[0].image, "alpine:3");
        assert_eq!(p.steps[1].image, "rust:1");
        assert_eq!(p.steps[0].secrets, ["TOKEN"]);
        assert!(
            p.runs_on_push("main") && p.runs_on_push("release/1.2") && !p.runs_on_push("feature")
        );
    }

    #[test]
    fn rejects_bad_pipelines() {
        for (src, want) in [
            ("steps: []", "no steps"),
            ("steps:\n  - name: a\n    run: x\n", "no image"),
            (
                "image: '--privileged'\nsteps:\n  - name: a\n    run: x\n",
                "not a valid image",
            ),
            (
                "image: a\nsteps:\n  - name: a\n    run: x\n    env: {'BAD NAME': x}\n",
                "environment variable",
            ),
            (
                "image: a\nsteps:\n  - name: a\n    run: x\n    privileged: true\n",
                "unknown field",
            ),
            (
                "image: a\ntimeout_minutes: 9999\nsteps:\n  - name: a\n    run: x\n",
                "timeout_minutes",
            ),
            (
                "image: a\nsteps:\n  - name: a\n    run: '  '\n",
                "run must not be empty",
            ),
            ("not: [valid", "invalid pipeline file"),
        ] {
            let err = parse(src).unwrap_err();
            assert!(err.contains(want), "{src:?}: got {err:?}, want {want:?}");
        }
    }

    #[test]
    fn globs() {
        assert!(glob_match("main", "main"));
        assert!(!glob_match("main", "main2"));
        assert!(glob_match("release/*", "release/1.0"));
        assert!(glob_match("*", "anything/at/all"));
        assert!(glob_match("feat-*-x", "feat-abc-x"));
        assert!(!glob_match("feat-*-x", "feat-abc-y"));
        assert!(!glob_match("a*a", "a"));
    }
}
