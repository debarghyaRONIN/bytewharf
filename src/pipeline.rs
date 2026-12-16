//! The pipeline file, `.bytewharf/pipeline.yaml`.
//!
//! A pipeline is a set of jobs. Jobs run in parallel unless one `needs` another; the steps of a
//! job run in order in one workspace. The shortest file is a single job written as `steps:`:
//!
//! ```yaml
//! image: alpine:3
//! steps:
//!   - name: test
//!     run: make test
//! ```
//!
//! The full form:
//!
//! ```yaml
//! image: rust:1            # default image (optional)
//! branches: [main, "release/*"]   # push events only run on these (optional; default: all)
//! triggers: [push, pull_request]   # events that start runs (optional; default: all of them;
//!                          # manual runs always work)
//! timeout_minutes: 30      # default per-job limit (optional; default 60, max 360)
//! include: [.bytewharf/common.yaml, "tools:ci/rust.yaml@main"]  # more jobs from other files
//! jobs:
//!   build:
//!     steps: [{name: build, run: cargo build}]
//!     generate: ci/more.yaml   # after the job, this file's jobs are added to the run
//!   test:
//!     needs: [build]
//!     matrix: {toolchain: [stable, beta]}   # one job per value: "test (stable)", "test (beta)"
//!     image: "rust:${{ matrix.toolchain }}"
//!     retries: 2               # run again on failure, up to twice
//!     steps: [{name: test, run: cargo test}]
//!   lint:
//!     uses: .bytewharf/templates/lint.yaml   # a job template, filled in with `with:`
//!     with: {path: src}
//!   approve:
//!     needs: [test]
//!     if: branch == 'main'     # see `expr` for the condition language
//!     approval: {approvers: [alice, bob], min: 1, message: Ship it?}
//!   deploy:
//!     needs: [approve]
//!     trigger: {repo: infra, branch: main, wait: true}   # run another repository's pipeline
//!   notify:
//!     needs: [deploy]
//!     if: failure()
//!     steps: [{name: page, run: ./page-oncall.sh, secrets: [PAGER_TOKEN]}]
//! ```
//!
//! A template file is one job, with optional `inputs:` (name to default; null means required)
//! that `${{ inputs.NAME }}` refers to. File references are a path in the same repository and
//! commit, or `repo:path` or `repo:path@ref` for another repository in the same project.

pub mod expr;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};

pub const PIPELINE_PATH: &str = ".bytewharf/pipeline.yaml";
const MAX_STEPS: usize = 50;
const MAX_JOBS: usize = 64;
const MAX_MATRIX: usize = 32;
const MAX_RETRIES: u32 = 5;
const MAX_INCLUDES: usize = 10;
const MAX_PARALLEL: u32 = 32;
const MAX_PATHS: usize = 20;
const MAX_LABELS: usize = 10;
/// Artifacts are kept this many days unless the job says otherwise.
pub const DEFAULT_ARTIFACT_DAYS: u32 = 30;
const MAX_ARTIFACT_DAYS: u32 = 365;
const DEFAULT_TIMEOUT: u32 = 60;
const MAX_TIMEOUT: u32 = 360;
/// The job a file's top-level `steps:` becomes.
pub const DEFAULT_JOB: &str = "pipeline";

/// The events a pipeline can name in `triggers`.
pub const TRIGGER_EVENTS: [&str; 6] = [
    "push",
    "pull_request",
    "merge_queue",
    "webhook",
    "schedule",
    "pipeline",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPipeline {
    image: Option<String>,
    #[serde(default)]
    branches: Vec<String>,
    triggers: Option<Vec<String>>,
    timeout_minutes: Option<u32>,
    #[serde(default)]
    include: Vec<String>,
    steps: Option<Value>,
    jobs: Option<Mapping>,
}

/// An included file, or a generated one: jobs and their default image.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFragment {
    image: Option<String>,
    jobs: Mapping,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJob {
    image: Option<String>,
    #[serde(default)]
    needs: Vec<String>,
    #[serde(rename = "if")]
    condition: Option<String>,
    retries: Option<u32>,
    timeout_minutes: Option<u32>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// Target CD environment slug (e.g. "staging" or "production").
    environment: Option<String>,
    /// Execution engine: docker (default), podman, or shell/native (steps run on the runner host).
    executor: Option<String>,
    steps: Option<Vec<RawStep>>,
    generate: Option<String>,
    approval: Option<RawApproval>,
    trigger: Option<RawTrigger>,
    #[serde(default)]
    runs_on: Vec<String>,
    resources: Option<Resources>,
    artifacts: Option<RawArtifacts>,
    cache: Option<RawCache>,
    reports: Option<RawReports>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArtifacts {
    paths: Vec<String>,
    expire_in_days: Option<u32>,
    /// Also keep them when the job fails.
    #[serde(default)]
    always: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCache {
    key: String,
    paths: Vec<String>,
    #[serde(default)]
    restore_keys: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReports {
    #[serde(default)]
    junit: Vec<String>,
}

/// CPU and memory for each of a job's step containers.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    /// Docker's --cpus, e.g. "1.5".
    pub cpus: Option<String>,
    /// Docker's --memory, e.g. "512m" or "4g".
    pub memory: Option<String>,
}

/// Files a job keeps after it finishes, for people and for the jobs that need it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Artifacts {
    pub paths: Vec<String>,
    pub expire_in_days: u32,
    pub always: bool,
}

/// Directories saved under a key per repository, restored by later jobs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Cache {
    /// May use `${{ hashFiles('path', …) }}`, filled in when the job is claimed.
    pub key: String,
    pub paths: Vec<String>,
    pub restore_keys: Vec<String>,
}

/// One of the copies a `parallel:` job is split into.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct Node {
    /// From 0.
    pub index: u32,
    pub total: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApproval {
    #[serde(default)]
    approvers: Vec<String>,
    min: Option<u32>,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTrigger {
    repo: String,
    branch: Option<String>,
    #[serde(default = "yes")]
    wait: bool,
}

fn yes() -> bool {
    true
}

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
    pub jobs: Vec<Job>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    /// Unique in the run, e.g. "test (stable)".
    pub name: String,
    /// The name in the file, shared by a matrix's jobs; what `needs` refers to.
    pub group: String,
    /// Groups this job waits for.
    pub needs: Vec<String>,
    #[serde(rename = "if")]
    pub condition: Option<String>,
    pub retries: u32,
    pub timeout_minutes: u32,
    pub matrix: BTreeMap<String, String>,
    #[serde(default)]
    pub node: Option<Node>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(flatten)]
    pub kind: JobKind,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum JobKind {
    /// Steps a runner executes.
    #[serde(rename_all = "camelCase")]
    Steps {
        steps: Vec<Step>,
        /// A pipeline file the job writes, whose jobs join the run.
        generate: Option<String>,
        /// Labels a runner must have to run the job.
        #[serde(default)]
        runs_on: Vec<String>,
        /// Execution engine required by the job (None matches container executors).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executor: Option<String>,
        #[serde(default)]
        resources: Resources,
        #[serde(default)]
        artifacts: Option<Artifacts>,
        #[serde(default)]
        cache: Option<Cache>,
        /// JUnit XML files or directories of them.
        #[serde(default)]
        reports: Vec<String>,
    },
    /// Waits for people to approve.
    #[serde(rename_all = "camelCase")]
    Approval {
        /// Usernames; empty means any writer of the project.
        approvers: Vec<String>,
        min_approvals: u32,
        message: String,
    },
    /// Starts another repository's pipeline.
    #[serde(rename_all = "camelCase")]
    Trigger {
        repo: String,
        /// The branch to run; the repository's default branch when unset.
        branch: Option<String>,
        /// Finish with the other run's result rather than as soon as it starts.
        wait: bool,
    },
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

impl Job {
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            JobKind::Steps { .. } => "steps",
            JobKind::Approval { .. } => "approval",
            JobKind::Trigger { .. } => "trigger",
        }
    }

    pub fn steps(&self) -> &[Step] {
        match &self.kind {
            JobKind::Steps { steps, .. } => steps,
            _ => &[],
        }
    }

    pub fn runs_on(&self) -> &[String] {
        match &self.kind {
            JobKind::Steps { runs_on, .. } => runs_on,
            _ => &[],
        }
    }

    pub fn executor(&self) -> Option<&str> {
        match &self.kind {
            JobKind::Steps { executor, .. } => executor.as_deref(),
            _ => None,
        }
    }
}

/// A runner label: lowercase letters, digits, `-`, `_`, `.` and `:`.
pub fn valid_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 40
        && l.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.:".contains(c))
}

pub fn valid_cpus(c: &str) -> bool {
    c.parse::<f64>().is_ok_and(|n| n > 0.0 && n <= 64.0) && !c.contains(['e', 'E', '+', '-'])
}

pub fn valid_memory(m: &str) -> bool {
    let (num, unit) = m.split_at(m.trim_end_matches(['k', 'm', 'g', 'b']).len());
    !num.is_empty()
        && num.len() <= 10
        && num.chars().all(|c| c.is_ascii_digit())
        && matches!(unit, "m" | "g" | "mb" | "gb")
        && num.parse::<u64>().is_ok_and(|n| n > 0)
}

/// A cache key: printable, no spaces, within 200 characters; may contain `${{ hashFiles(…) }}`.
fn valid_cache_key(k: &str) -> bool {
    !k.trim().is_empty() && k.len() <= 200 && !k.chars().any(char::is_control)
}

/// Reads the files a pipeline refers to (see the module docs for the reference forms).
pub trait Loader {
    fn load(&mut self, reference: &str) -> impl Future<Output = Result<String, String>> + Send;
}

/// A loader for pipelines that refer to no other files.
pub struct NoFiles;

impl Loader for NoFiles {
    async fn load(&mut self, reference: &str) -> Result<String, String> {
        Err(format!("{reference}: other files cannot be read here"))
    }
}

pub fn valid_env_name(n: &str) -> bool {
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

/// A path inside the workspace: relative, without `..`.
fn valid_workspace_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 255
        && !p.starts_with('/')
        && !p.contains('\\')
        && !p.split('/').any(|c| c == ".." || c.is_empty())
        && !p.chars().any(char::is_control)
}

/// Replaces `${{ <prefix>.NAME }}` in every string of `v`. Other `${{ … }}` are left alone.
fn substitute(
    v: &mut Value,
    prefix: &str,
    values: &BTreeMap<String, String>,
) -> Result<(), String> {
    match v {
        Value::String(s) => {
            let mut out = String::new();
            let mut rest = s.as_str();
            while let Some(start) = rest.find("${{") {
                let Some(len) = rest[start..].find("}}") else {
                    break;
                };
                let inner = rest[start + 3..start + len].trim();
                out.push_str(&rest[..start]);
                match inner.strip_prefix(prefix).and_then(|r| r.strip_prefix('.')) {
                    Some(key) => out.push_str(
                        values
                            .get(key)
                            .ok_or_else(|| format!("${{{{ {inner} }}}} is not defined"))?,
                    ),
                    None => out.push_str(&rest[start..start + len + 2]),
                }
                rest = &rest[start + len + 2..];
            }
            out.push_str(rest);
            *s = out;
        }
        Value::Sequence(items) => {
            for i in items {
                substitute(i, prefix, values)?;
            }
        }
        Value::Mapping(m) => {
            for (_, val) in m.iter_mut() {
                substitute(val, prefix, values)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn key_name(k: &Value) -> Result<String, String> {
    scalar(k).ok_or_else(|| "job names must be text".to_string())
}

/// A job as written, before templates and matrices are applied.
struct Entry {
    name: String,
    body: Value,
    default_image: Option<String>,
}

pub async fn parse(source: &str) -> Result<Pipeline, String> {
    parse_with(source, &mut NoFiles).await
}

pub async fn parse_with<L: Loader>(source: &str, loader: &mut L) -> Result<Pipeline, String> {
    let raw: RawPipeline =
        serde_yaml_ng::from_str(source).map_err(|e| format!("invalid pipeline file: {e}"))?;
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
    if raw.include.len() > MAX_INCLUDES {
        return Err(format!("at most {MAX_INCLUDES} files can be included"));
    }

    let mut entries = Vec::new();
    for reference in &raw.include {
        let text = loader.load(reference).await?;
        let frag: RawFragment = serde_yaml_ng::from_str(&text)
            .map_err(|e| format!("{reference}: invalid included file: {e}"))?;
        for (k, body) in frag.jobs {
            entries.push(Entry {
                name: key_name(&k)?,
                body,
                default_image: frag.image.clone().or_else(|| raw.image.clone()),
            });
        }
    }
    match (raw.steps, raw.jobs) {
        (Some(_), Some(_)) => return Err("use either steps or jobs, not both".into()),
        (Some(steps), None) => {
            let mut body = Mapping::new();
            body.insert("steps".into(), steps);
            entries.push(Entry {
                name: DEFAULT_JOB.into(),
                body: Value::Mapping(body),
                default_image: raw.image.clone(),
            });
        }
        (None, Some(jobs)) => {
            for (k, body) in jobs {
                entries.push(Entry {
                    name: key_name(&k)?,
                    body,
                    default_image: raw.image.clone(),
                });
            }
        }
        (None, None) if entries.is_empty() => return Err("the pipeline has no steps".into()),
        (None, None) => {}
    }
    let jobs = build_jobs(entries, timeout_minutes, loader, &BTreeSet::new()).await?;
    Ok(Pipeline {
        branches: raw.branches,
        triggers,
        timeout_minutes,
        jobs,
    })
}

/// Parses a file a job generated: `jobs:` and an optional default `image:`. Its jobs may need
/// each other or any of `existing` (groups already in the run).
pub async fn parse_fragment<L: Loader>(
    source: &str,
    timeout_minutes: u32,
    existing: &BTreeSet<String>,
    loader: &mut L,
) -> Result<Vec<Job>, String> {
    let frag: RawFragment =
        serde_yaml_ng::from_str(source).map_err(|e| format!("invalid generated file: {e}"))?;
    let mut entries = Vec::new();
    for (k, body) in frag.jobs {
        entries.push(Entry {
            name: key_name(&k)?,
            body,
            default_image: frag.image.clone(),
        });
    }
    if entries.is_empty() {
        return Err("the generated file has no jobs".into());
    }
    build_jobs(entries, timeout_minutes, loader, existing).await
}

async fn build_jobs<L: Loader>(
    entries: Vec<Entry>,
    timeout_minutes: u32,
    loader: &mut L,
    existing: &BTreeSet<String>,
) -> Result<Vec<Job>, String> {
    let mut jobs: Vec<Job> = Vec::new();
    let mut groups: BTreeSet<String> = BTreeSet::new();
    for entry in entries {
        let label = format!("job {:?}", entry.name);
        if entry.name.trim().is_empty()
            || entry.name.len() > 60
            || entry.name.contains(['(', ')', ','])
        {
            return Err(format!(
                "{label}: names are 1-60 characters without parentheses or commas"
            ));
        }
        if !groups.insert(entry.name.clone()) || existing.contains(&entry.name) {
            return Err(format!("{label} is defined twice"));
        }
        let Value::Mapping(mut body) = entry.body else {
            return Err(format!("{label} must be a mapping"));
        };
        let body = if let Some(reference) = body.remove("uses") {
            let reference =
                scalar(&reference).ok_or_else(|| format!("{label}: uses must be a file"))?;
            let with = match body.remove("with") {
                None => BTreeMap::new(),
                Some(Value::Mapping(m)) => m
                    .iter()
                    .map(|(k, v)| {
                        Ok((
                            key_name(k)?,
                            scalar(v)
                                .ok_or_else(|| format!("{label}: with values must be text"))?,
                        ))
                    })
                    .collect::<Result<_, String>>()?,
                Some(_) => return Err(format!("{label}: with must be a mapping")),
            };
            let text = loader
                .load(&reference)
                .await
                .map_err(|e| format!("{label}: {e}"))?;
            let template =
                apply_template(&text, &with).map_err(|e| format!("{label}: {reference}: {e}"))?;
            // The using job's own settings win over the template's.
            let mut merged = template;
            for (k, v) in body {
                merged.insert(k, v);
            }
            merged
        } else {
            if body.contains_key("with") {
                return Err(format!(
                    "{label}: with is only for jobs that use a template"
                ));
            }
            body
        };
        for job in expand_matrix(&entry.name, body)? {
            let (name, matrix, body, node) = job;
            let raw: RawJob = serde_yaml_ng::from_value(Value::Mapping(body))
                .map_err(|e| format!("job {name:?}: {e}"))?;
            let mut job = validate_job(
                name,
                entry.name.clone(),
                matrix,
                raw,
                entry.default_image.as_deref(),
                timeout_minutes,
            )?;
            job.node = node;
            jobs.push(job);
            if jobs.len() > MAX_JOBS {
                return Err(format!("a run has at most {MAX_JOBS} jobs"));
            }
        }
    }
    // Needs refer to known groups, and there are no cycles.
    for job in &jobs {
        for need in &job.needs {
            if need == &job.group {
                return Err(format!("job {:?} needs itself", job.group));
            }
            if !groups.contains(need) && !existing.contains(need) {
                return Err(format!("job {:?} needs unknown job {need:?}", job.group));
            }
        }
    }
    let mut deps: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for job in &jobs {
        deps.entry(job.group.as_str()).or_default().extend(
            job.needs
                .iter()
                .map(String::as_str)
                .filter(|n| groups.contains(*n)),
        );
    }
    let mut done: BTreeSet<&str> = BTreeSet::new();
    while done.len() < deps.len() {
        let ready: Vec<&str> = deps
            .iter()
            .filter(|(g, d)| !done.contains(*g) && d.iter().all(|n| done.contains(n)))
            .map(|(g, _)| *g)
            .collect();
        if ready.is_empty() {
            let stuck: Vec<&str> = deps
                .keys()
                .filter(|g| !done.contains(*g))
                .copied()
                .collect();
            return Err(format!(
                "jobs need each other in a cycle: {}",
                stuck.join(", ")
            ));
        }
        done.extend(ready);
    }
    Ok(jobs)
}

/// Fills a template's `${{ inputs.NAME }}` from `with` and its declared defaults.
fn apply_template(text: &str, with: &BTreeMap<String, String>) -> Result<Mapping, String> {
    let Value::Mapping(mut m) =
        serde_yaml_ng::from_str::<Value>(text).map_err(|e| format!("invalid template: {e}"))?
    else {
        return Err("a template must be a mapping".into());
    };
    if m.contains_key("uses") {
        return Err("a template cannot use another template".into());
    }
    let mut inputs: BTreeMap<String, String> = BTreeMap::new();
    let mut declared = BTreeSet::new();
    if let Some(decl) = m.remove("inputs") {
        let Value::Mapping(decl) = decl else {
            return Err("inputs must be a mapping".into());
        };
        for (k, default) in decl {
            let k = key_name(&k)?;
            declared.insert(k.clone());
            match with.get(&k) {
                Some(v) => {
                    inputs.insert(k, v.clone());
                }
                None => match scalar(&default) {
                    Some(d) => {
                        inputs.insert(k, d);
                    }
                    None => return Err(format!("input {k:?} is required")),
                },
            }
        }
    }
    if let Some(unknown) = with.keys().find(|k| !declared.contains(*k)) {
        return Err(format!("the template has no input {unknown:?}"));
    }
    let mut v = Value::Mapping(m);
    substitute(&mut v, "inputs", &inputs)?;
    match v {
        Value::Mapping(m) => Ok(m),
        _ => unreachable!(),
    }
}

type Expanded = (String, BTreeMap<String, String>, Mapping, Option<Node>);
type MatrixJob = (String, BTreeMap<String, String>, Mapping);

/// One job per combination of matrix values, with `${{ matrix.KEY }}` filled in.
fn expand_matrix(name: &str, mut body: Mapping) -> Result<Vec<Expanded>, String> {
    let parallel = match body.remove("parallel") {
        None => None,
        Some(v) => match v.as_u64() {
            Some(n) if (2..=u64::from(MAX_PARALLEL)).contains(&n) => Some(n as u32),
            _ => {
                return Err(format!(
                    "job {name:?}: parallel must be a number from 2 to {MAX_PARALLEL}"
                ));
            }
        },
    };
    let jobs = matrix_jobs(name, body)?;
    let Some(total) = parallel else {
        return Ok(jobs.into_iter().map(|(n, m, b)| (n, m, b, None)).collect());
    };
    if jobs.len() * total as usize > MAX_MATRIX {
        return Err(format!(
            "job {name:?}: a matrix and parallel make at most {MAX_MATRIX} jobs"
        ));
    }
    Ok(jobs
        .into_iter()
        .flat_map(|(n, m, b)| {
            (0..total).map(move |index| {
                (
                    format!("{n} {}/{total}", index + 1),
                    m.clone(),
                    b.clone(),
                    Some(Node { index, total }),
                )
            })
        })
        .collect())
}

fn matrix_jobs(name: &str, mut body: Mapping) -> Result<Vec<MatrixJob>, String> {
    let Some(matrix) = body.remove("matrix") else {
        return Ok(vec![(name.to_string(), BTreeMap::new(), body)]);
    };
    let Value::Mapping(matrix) = matrix else {
        return Err(format!(
            "job {name:?}: matrix must map names to lists of values"
        ));
    };
    let mut combos: Vec<Vec<(String, String)>> = vec![vec![]];
    for (k, values) in matrix {
        let k = key_name(&k)?;
        if !valid_env_name(&k) {
            return Err(format!(
                "job {name:?}: matrix key {k:?} must be a plain name"
            ));
        }
        let Value::Sequence(values) = values else {
            return Err(format!("job {name:?}: matrix.{k} must be a list"));
        };
        if values.is_empty() {
            return Err(format!("job {name:?}: matrix.{k} is empty"));
        }
        let values: Vec<String> = values
            .iter()
            .map(|v| scalar(v).ok_or_else(|| format!("job {name:?}: matrix values must be text")))
            .collect::<Result<_, _>>()?;
        combos = combos
            .into_iter()
            .flat_map(|c| {
                let k = &k;
                values.iter().map(move |v| {
                    let mut c = c.clone();
                    c.push((k.clone(), v.clone()));
                    c
                })
            })
            .collect();
        if combos.len() > MAX_MATRIX {
            return Err(format!(
                "job {name:?}: a matrix makes at most {MAX_MATRIX} jobs"
            ));
        }
    }
    let mut out = Vec::new();
    for combo in combos {
        let values: BTreeMap<String, String> = combo.iter().cloned().collect();
        let mut v = Value::Mapping(body.clone());
        substitute(&mut v, "matrix", &values)?;
        let Value::Mapping(m) = v else { unreachable!() };
        let label = combo
            .iter()
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        out.push((format!("{name} ({label})"), values, m));
    }
    Ok(out)
}

fn validate_job(
    name: String,
    group: String,
    matrix: BTreeMap<String, String>,
    raw: RawJob,
    default_image: Option<&str>,
    default_timeout: u32,
) -> Result<Job, String> {
    let label = format!("job {name:?}");
    if let Some(c) = &raw.condition {
        expr::parse(c).map_err(|e| format!("{label}: if: {e}"))?;
    }
    let retries = raw.retries.unwrap_or(0);
    if retries > MAX_RETRIES {
        return Err(format!("{label}: retries is at most {MAX_RETRIES}"));
    }
    let timeout_minutes = raw.timeout_minutes.unwrap_or(default_timeout);
    if timeout_minutes == 0 || timeout_minutes > MAX_TIMEOUT {
        return Err(format!(
            "{label}: timeout_minutes must be between 1 and {MAX_TIMEOUT}"
        ));
    }
    let kinds = [
        raw.steps.is_some(),
        raw.approval.is_some(),
        raw.trigger.is_some(),
    ]
    .iter()
    .filter(|k| **k)
    .count();
    if kinds != 1 {
        return Err(format!(
            "{label}: give exactly one of steps, approval, trigger or uses"
        ));
    }
    let only_steps = |field: &str, set: bool| {
        if set {
            Err(format!("{label}: {field} only applies to jobs with steps"))
        } else {
            Ok(())
        }
    };
    let kind = if let Some(raw_steps) = raw.steps {
        if raw_steps.is_empty() {
            return Err(format!("{label} has no steps"));
        }
        if raw_steps.len() > MAX_STEPS {
            return Err(format!("{label}: at most {MAX_STEPS} steps are allowed"));
        }
        for name in raw.env.keys() {
            if !valid_env_name(name) {
                return Err(format!(
                    "{label}: {name:?} is not a valid environment variable name"
                ));
            }
        }
        if let Some(g) = &raw.generate
            && !valid_workspace_path(g)
        {
            return Err(format!(
                "{label}: generate must be a relative path in the workspace"
            ));
        }
        if raw.runs_on.len() > MAX_LABELS {
            return Err(format!(
                "{label}: runs_on lists at most {MAX_LABELS} labels"
            ));
        }
        if let Some(bad) = raw.runs_on.iter().find(|l| !valid_label(l)) {
            return Err(format!(
                "{label}: runs_on: {bad:?} is not a label (lowercase letters, digits, - _ . :)"
            ));
        }
        let resources = raw.resources.unwrap_or_default();
        if let Some(c) = &resources.cpus
            && !valid_cpus(c)
        {
            return Err(format!(
                "{label}: resources.cpus must be a number from 0.01 to 64"
            ));
        }
        if let Some(m) = &resources.memory
            && !valid_memory(m)
        {
            return Err(format!("{label}: resources.memory must be like 512m or 4g"));
        }
        let paths = |field: &str, list: &[String]| -> Result<(), String> {
            if list.is_empty() || list.len() > MAX_PATHS {
                return Err(format!("{label}: {field} lists 1 to {MAX_PATHS} paths"));
            }
            match list.iter().find(|p| !valid_workspace_path(p)) {
                Some(p) => Err(format!(
                    "{label}: {field}: {p:?} must be a relative path in the workspace"
                )),
                None => Ok(()),
            }
        };
        let artifacts = match raw.artifacts {
            None => None,
            Some(a) => {
                paths("artifacts.paths", &a.paths)?;
                let days = a.expire_in_days.unwrap_or(DEFAULT_ARTIFACT_DAYS);
                if days == 0 || days > MAX_ARTIFACT_DAYS {
                    return Err(format!(
                        "{label}: artifacts.expire_in_days must be 1 to {MAX_ARTIFACT_DAYS}"
                    ));
                }
                Some(Artifacts {
                    paths: a.paths,
                    expire_in_days: days,
                    always: a.always,
                })
            }
        };
        let cache = match raw.cache {
            None => None,
            Some(c) => {
                paths("cache.paths", &c.paths)?;
                if !valid_cache_key(&c.key) || !c.restore_keys.iter().all(|k| valid_cache_key(k)) {
                    return Err(format!(
                        "{label}: cache keys are 1-200 printable characters"
                    ));
                }
                if c.restore_keys.len() > 5 {
                    return Err(format!("{label}: cache.restore_keys lists at most 5 keys"));
                }
                Some(Cache {
                    key: c.key,
                    paths: c.paths,
                    restore_keys: c.restore_keys,
                })
            }
        };
        let reports = match raw.reports {
            None => vec![],
            Some(r) => {
                paths("reports.junit", &r.junit)?;
                r.junit
            }
        };
        if let Some(env_slug) = &raw.environment
            && !valid_label(env_slug)
        {
            return Err(format!(
                "{label}: environment {env_slug:?} must be a valid environment slug"
            ));
        }
        let executor = match raw.executor {
            Some(ref ex) => {
                let norm = crate::completions::normalize_executor(ex)
                    .map_err(|e| format!("{label}: {e}"))?;
                Some(norm)
            }
            None => None,
        };
        let require_image = executor
            .as_deref()
            .is_none_or(crate::completions::executor_requires_container_image);
        let mut steps = Vec::with_capacity(raw_steps.len());
        for (i, s) in raw_steps.into_iter().enumerate() {
            steps.push(validate_step(
                &label,
                i,
                s,
                raw.image.as_deref().or(default_image),
                &raw.env,
                require_image,
            )?);
        }
        JobKind::Steps {
            steps,
            generate: raw.generate,
            runs_on: raw.runs_on,
            executor,
            resources,
            artifacts,
            cache,
            reports,
        }
    } else {
        for (field, set) in [
            ("runs_on", !raw.runs_on.is_empty()),
            ("executor", raw.executor.is_some()),
            ("resources", raw.resources.is_some()),
            ("artifacts", raw.artifacts.is_some()),
            ("cache", raw.cache.is_some()),
            ("reports", raw.reports.is_some()),
        ] {
            only_steps(field, set)?;
        }
        only_steps("image", raw.image.is_some())?;
        only_steps("env", !raw.env.is_empty())?;
        only_steps("environment", raw.environment.is_some())?;
        only_steps("generate", raw.generate.is_some())?;
        if retries > 0 {
            return Err(format!("{label}: retries only applies to jobs with steps"));
        }
        if let Some(a) = raw.approval {
            let min = a.min.unwrap_or(1);
            if min == 0 || min > 10 {
                return Err(format!("{label}: approval.min must be 1 to 10"));
            }
            if !a.approvers.is_empty() && (min as usize) > a.approvers.len() {
                return Err(format!(
                    "{label}: approval.min is more than the approvers listed"
                ));
            }
            if a.message.len() > 500 {
                return Err(format!(
                    "{label}: approval.message is at most 500 characters"
                ));
            }
            JobKind::Approval {
                approvers: a.approvers,
                min_approvals: min,
                message: a.message,
            }
        } else {
            let t = raw.trigger.expect("one kind is set");
            if t.repo.is_empty() || t.repo.len() > 63 {
                return Err(format!("{label}: trigger.repo must name a repository"));
            }
            JobKind::Trigger {
                repo: t.repo,
                branch: t.branch,
                wait: t.wait,
            }
        }
    };
    let mut needs = raw.needs;
    needs.dedup();
    Ok(Job {
        name,
        group,
        needs,
        condition: raw.condition,
        retries,
        timeout_minutes,
        matrix,
        node: None,
        environment: raw.environment,
        kind,
    })
}

fn validate_step(
    job: &str,
    i: usize,
    s: RawStep,
    image: Option<&str>,
    job_env: &BTreeMap<String, String>,
    require_image: bool,
) -> Result<Step, String> {
    let label = if s.name.trim().is_empty() {
        format!("{job}: step {}", i + 1)
    } else {
        format!("{job}: step {:?}", s.name)
    };
    if s.name.trim().is_empty() || s.name.len() > 100 {
        return Err(format!("{label}: name must be 1-100 characters"));
    }
    let image = match s.image.or_else(|| image.map(str::to_string)) {
        Some(img) => {
            if !valid_image(&img) {
                return Err(format!("{label}: {img:?} is not a valid image reference"));
            }
            img
        }
        None if !require_image => String::from("host"),
        None => {
            return Err(format!(
                "{label}: no image (set one on the step, the job or the file)"
            ));
        }
    };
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
    let mut env = job_env.clone();
    env.extend(s.env);
    if let Some(dup) = s.secrets.iter().find(|n| env.contains_key(*n)) {
        return Err(format!(
            "{label}: {dup} is both an env variable and a secret"
        ));
    }
    Ok(Step {
        name: s.name.trim().to_string(),
        image,
        run: s.run,
        env,
        secrets: s.secrets,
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

    struct Files(HashMap<&'static str, &'static str>);

    impl Loader for Files {
        async fn load(&mut self, reference: &str) -> Result<String, String> {
            self.0
                .get(reference)
                .map(|s| s.to_string())
                .ok_or_else(|| format!("{reference}: not found"))
        }
    }

    #[tokio::test]
    async fn parses_a_single_job_pipeline() {
        let p = parse(
            "image: alpine:3\nbranches: [main, 'release/*']\nsteps:\n  - name: test\n    run: echo hi\n    env: {A: '1'}\n    secrets: [TOKEN]\n  - name: other\n    image: rust:1\n    run: cargo test\n",
        )
        .await
        .unwrap();
        assert_eq!(p.timeout_minutes, 60);
        assert_eq!(p.jobs.len(), 1);
        let steps = p.jobs[0].steps();
        assert_eq!(p.jobs[0].name, DEFAULT_JOB);
        assert_eq!(steps[0].image, "alpine:3");
        assert_eq!(steps[1].image, "rust:1");
        assert_eq!(steps[0].secrets, ["TOKEN"]);
        assert!(
            p.runs_on_push("main") && p.runs_on_push("release/1.2") && !p.runs_on_push("feature")
        );
    }

    #[tokio::test]
    async fn parses_jobs_matrices_and_templates() {
        let mut files = Files(HashMap::from([
            (
                ".bytewharf/lint.yaml",
                "inputs: {path: '.', tool: null}\nimage: alpine:3\nsteps:\n  - name: lint\n    run: ${{ inputs.tool }} ${{ inputs.path }}\n",
            ),
            (
                "shared:ci/common.yaml@main",
                "image: busybox:1\njobs:\n  audit:\n    steps: [{name: audit, run: audit}]\n",
            ),
        ]));
        let p = parse_with(
            r#"
image: alpine:3
include: ["shared:ci/common.yaml@main"]
jobs:
  build:
    env: {MODE: release}
    steps: [{name: build, run: make, env: {X: "1"}}]
    generate: out/more.yaml
  test:
    needs: [build]
    matrix: {v: [1, 2], os: [a, b]}
    image: "rust:${{ matrix.v }}"
    retries: 2
    steps: [{name: "test ${{ matrix.os }}", run: "echo ${{ matrix.os }} ${{ github.x }}"}]
  lint:
    uses: .bytewharf/lint.yaml
    with: {tool: clippy}
    needs: [build]
  gate:
    needs: [test, lint]
    if: branch == 'main'
    approval: {approvers: [alice], message: Ship?}
  downstream:
    needs: [gate]
    trigger: {repo: infra}
"#,
            &mut files,
        )
        .await
        .unwrap();
        let names: Vec<&str> = p.jobs.iter().map(|j| j.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "audit",
                "build",
                "test (1, a)",
                "test (1, b)",
                "test (2, a)",
                "test (2, b)",
                "lint",
                "gate",
                "downstream"
            ]
        );
        assert_eq!(p.jobs[0].steps()[0].image, "busybox:1");
        assert_eq!(p.jobs[1].steps()[0].env["MODE"], "release");
        assert_eq!(p.jobs[1].steps()[0].env["X"], "1");
        let t = &p.jobs[3];
        assert_eq!((t.group.as_str(), t.retries), ("test", 2));
        assert_eq!(t.steps()[0].image, "rust:1");
        assert_eq!(t.steps()[0].name, "test b");
        assert_eq!(
            t.steps()[0].run,
            "echo b ${{ github.x }}",
            "other expressions are kept"
        );
        assert_eq!(t.matrix["os"], "b");
        assert_eq!(p.jobs[6].steps()[0].run, "clippy .");
        assert_eq!(p.jobs[6].needs, ["build"]);
        assert!(matches!(
            &p.jobs[7].kind,
            JobKind::Approval {
                min_approvals: 1,
                ..
            }
        ));
        assert!(matches!(
            &p.jobs[8].kind,
            JobKind::Trigger {
                wait: true,
                branch: None,
                ..
            }
        ));
        // Stored with the run and read back.
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<Pipeline>(&json).unwrap(), p);
    }

    #[tokio::test]
    async fn rejects_bad_pipelines() {
        for (src, want) in [
            ("steps: []", "has no steps"),
            ("image: a", "has no steps"),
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
            (
                "image: a\nsteps: [{name: a, run: x}]\njobs: {}",
                "either steps or jobs",
            ),
            (
                "image: a\njobs:\n  a: {needs: [b], steps: [{name: a, run: x}]}\n",
                "unknown job",
            ),
            (
                "image: a\njobs:\n  a: {needs: [b], steps: [{name: a, run: x}]}\n  b: {needs: [a], steps: [{name: a, run: x}]}\n",
                "cycle",
            ),
            (
                "image: a\njobs:\n  a: {needs: [a], steps: [{name: a, run: x}]}\n",
                "needs itself",
            ),
            (
                "image: a\njobs:\n  a: {if: 'branch = 1', steps: [{name: a, run: x}]}\n",
                "if:",
            ),
            (
                "image: a\njobs:\n  a: {retries: 9, steps: [{name: a, run: x}]}\n",
                "retries",
            ),
            (
                "image: a\njobs:\n  a: {approval: {}, steps: [{name: a, run: x}]}\n",
                "exactly one",
            ),
            (
                "image: a\njobs:\n  a: {approval: {approvers: [x], min: 2}}\n",
                "more than the approvers",
            ),
            (
                "image: a\njobs:\n  a: {matrix: {v: []}, steps: [{name: a, run: x}]}\n",
                "empty",
            ),
            (
                "image: a\njobs:\n  a: {matrix: {v: [1]}, steps: [{name: a, run: '${{ matrix.w }}'}]}\n",
                "not defined",
            ),
            (
                "image: a\njobs:\n  a: {generate: ../x, steps: [{name: a, run: x}]}\n",
                "generate",
            ),
            (
                "image: a\njobs:\n  'a (b)': {steps: [{name: a, run: x}]}\n",
                "parentheses",
            ),
            (
                "image: a\njobs:\n  a: {uses: t.yaml}\n",
                "cannot be read here",
            ),
            (
                "image: a\njobs:\n  a: {with: {x: 1}, steps: [{name: a, run: x}]}\n",
                "only for jobs that use",
            ),
        ] {
            let err = parse(src).await.unwrap_err();
            assert!(err.contains(want), "{src:?}: got {err:?}, want {want:?}");
        }
        let mut files = Files(HashMap::from([(
            "t.yaml",
            "inputs: {x: null}\nsteps: [{name: a, image: a, run: x}]\n",
        )]));
        let err = parse_with("jobs:\n  a: {uses: t.yaml}\n", &mut files)
            .await
            .unwrap_err();
        assert!(err.contains("required"), "{err}");
        let err = parse_with(
            "jobs:\n  a: {uses: t.yaml, with: {x: 1, y: 2}}\n",
            &mut files,
        )
        .await
        .unwrap_err();
        assert!(err.contains("no input \"y\""), "{err}");
    }

    #[tokio::test]
    async fn fragments() {
        let existing = BTreeSet::from(["build".to_string()]);
        let jobs = parse_fragment(
            "image: alpine:3\njobs:\n  x: {needs: [build], steps: [{name: x, run: x}]}\n  y: {needs: [x], steps: [{name: y, run: y}]}\n",
            60,
            &existing,
            &mut NoFiles,
        )
        .await
        .unwrap();
        assert_eq!(jobs.len(), 2);
        let err = parse_fragment(
            "image: a\njobs:\n  build: {steps: [{name: x, run: x}]}\n",
            60,
            &existing,
            &mut NoFiles,
        )
        .await
        .unwrap_err();
        assert!(err.contains("defined twice"), "{err}");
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
