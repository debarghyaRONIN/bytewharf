//! Pure-Rust Phase 22 Security Scanners, Priority Scoring, Policy Evaluation, SARIF v2.1.0
//! Ingestion, and Compliance Reporting:
//! - SAST (multi-language static analysis for SQLi, CMDi, XSS, TLS bypass, weak crypto, unsafe deserialization)
//! - Secret leak detection (AWS, GitHub, Stripe, Slack, PEM private keys, Bytewharf tokens, hardcoded credentials)
//! - Container / Dockerfile security checks
//! - Infrastructure as Code (Terraform, CloudFormation, Docker Compose)
//! - Kubernetes Pod/Deployment/RBAC security checks
//! - License compliance scanning against allow/deny policy
//! - EPSS/CVSS-style vulnerability prioritization & remediation generation
//! - SARIF v2.1.0 normalization
//! - Compliance framework control evaluation (SOC 2, ISO 27001, OWASP Top 10, NIST 800-53, PCI-DSS)

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::supply_chain::Component;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawFinding {
    pub fingerprint: String,
    pub category: String,
    pub scanner: String,
    pub rule_id: String,
    pub cwe_or_cve: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub priority_score: f64,
    pub priority_tier: String,
    pub file_path: String,
    pub start_line: i64,
    pub end_line: i64,
    pub snippet: String,
    pub component_name: String,
    pub component_version: String,
    pub license_id: String,
    pub fixed_version: String,
    pub remediation_summary: String,
    pub remediation_patch: String,
}

pub fn fingerprint_of(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0]);
    }
    hex::encode(&h.finalize()[..16])
}

pub fn mask_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}****{tail}")
}

/// Computes deterministic risk priority score (0..=100) and SLA tier (`P0`..`P3`).
pub fn score_priority(
    severity: &str,
    category: &str,
    has_fix: bool,
    is_iac_public: bool,
) -> (f64, &'static str, i64) {
    let base: f64 = match severity {
        "critical" => 88.0,
        "high" => 70.0,
        "medium" => 46.0,
        "low" => 22.0,
        _ => 10.0,
    };
    let cat_boost = match category {
        "secret" => 10.0,
        "sast" | "kubernetes" => 6.0,
        "iac" if is_iac_public => 8.0,
        "sca" | "container" if has_fix => 5.0,
        _ => 0.0,
    };
    let score = (base + cat_boost).min(100.0);
    let (tier, sla_days) = if score >= 85.0 {
        ("P0", 1i64)
    } else if score >= 65.0 {
        ("P1", 7)
    } else if score >= 40.0 {
        ("P2", 30)
    } else {
        ("P3", 90)
    };
    (score, tier, sla_days * 86_400_000)
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    category: &str,
    scanner: &str,
    rule_id: &str,
    cwe_or_cve: &str,
    title: &str,
    description: &str,
    severity: &str,
    file_path: &str,
    line: usize,
    snippet: &str,
    remediation_summary: &str,
    remediation_patch: &str,
) -> RawFinding {
    let fp = fingerprint_of(&[category, rule_id, file_path, snippet.trim()]);
    let (score, tier, _) = score_priority(
        severity,
        category,
        !remediation_patch.is_empty(),
        cwe_or_cve.contains("0.0.0.0") || title.contains("public"),
    );
    RawFinding {
        fingerprint: fp,
        category: category.to_string(),
        scanner: scanner.to_string(),
        rule_id: rule_id.to_string(),
        cwe_or_cve: cwe_or_cve.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        severity: severity.to_string(),
        priority_score: score,
        priority_tier: tier.to_string(),
        file_path: file_path.to_string(),
        start_line: line as i64,
        end_line: line as i64,
        snippet: snippet.chars().take(240).collect(),
        component_name: String::new(),
        component_version: String::new(),
        license_id: String::new(),
        fixed_version: String::new(),
        remediation_summary: remediation_summary.to_string(),
        remediation_patch: remediation_patch.to_string(),
    }
}

// -------------------------------------------------------------------------------------------------
// 1. Static Application Security Testing (SAST)

struct LineRule {
    rule_id: &'static str,
    cwe: &'static str,
    severity: &'static str,
    title: &'static str,
    desc: &'static str,
    remedy: &'static str,
    patch: &'static str,
    regex: &'static LazyLock<Regex>,
}

static RE_SQLI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(SELECT|INSERT|UPDATE|DELETE)\s+.{0,40}(\{\}|%s|\$\{|"\s*\+\s*[A-Za-z_])"#)
        .unwrap()
});
static RE_CMDI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(Command::new\s*\(\s*["'](sh|bash|cmd)["']|os\.system\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True|child_process\.exec\s*\()"#).unwrap()
});
static RE_XSS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()"#).unwrap()
});
static RE_TLS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|danger_accept_invalid_certs\s*\(\s*true\)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["'])"#).unwrap()
});
static RE_WEAK_CRYPTO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(hashlib\.md5|hashlib\.sha1|createHash\s*\(\s*["'](md5|sha1)["']\)|crypto/md5|md5::compute)"#).unwrap()
});
static RE_UNSAFE_DESER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(pickle\.loads?\s*\(|yaml\.load\s*\([^)]*\)|Marshal\.load\s*\()"#).unwrap()
});
static RE_EVAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(^|[^.\w])(eval|new Function)\s*\("#).unwrap());

static SAST_RULES: &[LineRule] = &[
    LineRule {
        rule_id: "SAST-SQLI-001",
        cwe: "CWE-89",
        severity: "critical",
        title: "Potential SQL injection via formatted or concatenated query",
        desc: "Constructing SQL statements via string interpolation enables attacker-controlled SQL injection.",
        remedy: "Use parameterized prepared statements or query builder bindings instead of string formatting.",
        patch: "// Replace string formatting with bound parameters:\nconn.query_row(\"SELECT ... WHERE id = ?1\", [user_id], ...)",
        regex: &RE_SQLI,
    },
    LineRule {
        rule_id: "SAST-CMDI-001",
        cwe: "CWE-78",
        severity: "critical",
        title: "OS command execution through shell interpreter",
        desc: "Invoking a system shell or shell=True allows metacharacter injection when any argument is external input.",
        remedy: "Invoke executables directly with an argument array and set shell=False.",
        patch: "Command::new(\"git\").args([\"status\"])  # avoid sh -c / shell=True",
        regex: &RE_CMDI,
    },
    LineRule {
        rule_id: "SAST-XSS-001",
        cwe: "CWE-79",
        severity: "high",
        title: "Unsafe HTML injection sink (potential Cross-Site Scripting)",
        desc: "Direct DOM HTML assignment or dangerouslySetInnerHTML bypasses framework auto-escaping.",
        remedy: "Render plain text nodes or sanitize HTML with DOMPurify before rendering.",
        patch: "element.textContent = value; // or DOMPurify.sanitize(html)",
        regex: &RE_XSS,
    },
    LineRule {
        rule_id: "SAST-TLS-001",
        cwe: "CWE-295",
        severity: "high",
        title: "TLS certificate verification disabled",
        desc: "Disabling certificate validation allows trivial man-in-the-middle interception.",
        remedy: "Remove certificate validation bypasses and trust the explicit CA bundle instead.",
        patch: "verify=True  // or Danger/InsecureSkipVerify removed",
        regex: &RE_TLS,
    },
    LineRule {
        rule_id: "SAST-CRYPTO-001",
        cwe: "CWE-327",
        severity: "medium",
        title: "Use of weak cryptographic hash algorithm (MD5 / SHA-1)",
        desc: "MD5 and SHA-1 are collision-broken and unsuitable for integrity verification or credentials.",
        remedy: "Migrate to SHA-256 / SHA-384 for digests or Argon2id for password hashing.",
        patch: "use sha2::{Sha256, Digest}; // or hashlib.sha256(...)",
        regex: &RE_WEAK_CRYPTO,
    },
    LineRule {
        rule_id: "SAST-DESER-001",
        cwe: "CWE-502",
        severity: "high",
        title: "Unsafe untrusted deserialization",
        desc: "pickle/Marshal or unguarded yaml.load can execute arbitrary code when fed untrusted input.",
        remedy: "Use JSON, serde, or yaml.safe_load instead.",
        patch: "yaml.safe_load(stream)",
        regex: &RE_UNSAFE_DESER,
    },
    LineRule {
        rule_id: "SAST-EVAL-001",
        cwe: "CWE-95",
        severity: "high",
        title: "Dynamic code evaluation via eval() or new Function()",
        desc: "Evaluating dynamic strings as executable code exposes remote code execution vectors.",
        remedy: "Replace dynamic eval with structured JSON parsing or explicit dispatch maps.",
        patch: "JSON.parse(input)",
        regex: &RE_EVAL,
    },
];

fn is_code_file(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        ".rs", ".js", ".jsx", ".ts", ".tsx", ".py", ".go", ".java", ".rb", ".php", ".sh",
    ]
    .iter()
    .any(|ext| p.ends_with(ext))
}

pub fn scan_sast(path: &str, content: &str) -> Vec<RawFinding> {
    if !is_code_file(path) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        for rule in SAST_RULES {
            if rule.regex.is_match(line) {
                if rule.rule_id == "SAST-DESER-001" && line.contains("safe_load") {
                    continue;
                }
                out.push(make_finding(
                    "sast",
                    "bytewharf-sast",
                    rule.rule_id,
                    rule.cwe,
                    rule.title,
                    rule.desc,
                    rule.severity,
                    path,
                    idx + 1,
                    trimmed,
                    rule.remedy,
                    rule.patch,
                ));
            }
        }
    }
    out
}

// -------------------------------------------------------------------------------------------------
// 2. Secret leak detection

static RE_AWS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(AKIA[0-9A-Z]{16})\b").unwrap());
static RE_GH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b").unwrap()
});
static RE_STRIPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(sk_live_[A-Za-z0-9]{16,})\b").unwrap());
static RE_SLACK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b").unwrap());
static RE_PEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN (RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----").unwrap());
static RE_BWT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(bwt_[A-Za-z0-9]{12,})\b").unwrap());
static RE_GENERIC_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(api_key|secret_key|client_secret|db_password|private_token)\s*[:=]\s*["']([A-Za-z0-9_/+=-]{12,})["']"#).unwrap()
});

pub fn scan_secrets(path: &str, content: &str) -> Vec<RawFinding> {
    let mut out = Vec::new();
    let token_detectors: &[(&str, &str, &LazyLock<Regex>)] = &[
        (
            "SEC-AWS-001",
            "AWS Access Key ID exposed in repository",
            &RE_AWS,
        ),
        ("SEC-GH-001", "GitHub personal access token leaked", &RE_GH),
        (
            "SEC-STRIPE-001",
            "Stripe live API secret key leaked",
            &RE_STRIPE,
        ),
        ("SEC-SLACK-001", "Slack API token leaked", &RE_SLACK),
        ("SEC-BW-001", "Bytewharf personal API token leaked", &RE_BWT),
    ];

    for (idx, line) in content.lines().enumerate() {
        for (rule_id, title, re) in token_detectors {
            if let Some(m) = re.find(line) {
                let masked = mask_secret(m.as_str());
                out.push(make_finding(
                    "secret",
                    "bytewharf-secrets",
                    rule_id,
                    "CWE-798",
                    title,
                    "Hardcoded credentials committed to version control can be harvested by anyone with repository access.",
                    "critical",
                    path,
                    idx + 1,
                    &masked,
                    "Revoke the exposed token immediately and store it in Bytewharf Secrets.",
                    "secrets.<SECRET_NAME>  # inject via environment secrets at runtime",
                ));
            }
        }
        if RE_PEM.is_match(line) {
            out.push(make_finding(
                "secret",
                "bytewharf-secrets",
                "SEC-PRIVKEY-001",
                "CWE-321",
                "Private cryptographic key material committed",
                "PEM private key headers indicate raw private keys stored in source control.",
                "critical",
                path,
                idx + 1,
                "-----BEGIN **** PRIVATE KEY-----",
                "Remove private key from Git history, rotate keypair, and store in Bytewharf Secret Connectors.",
                "# Move private key out of repository and mount from Vault / encrypted secrets",
            ));
        }
        if let Some(caps) = RE_GENERIC_SECRET.captures(line)
            && let Some(val) = caps.get(2)
            && !val.as_str().contains("example")
            && !val.as_str().contains("changeme")
        {
            let key_name = caps.get(1).map_or("secret", |m| m.as_str());
            let masked = format!("{key_name} = \"{}\"", mask_secret(val.as_str()));
            out.push(make_finding(
                "secret",
                "bytewharf-secrets",
                "SEC-GENERIC-001",
                "CWE-798",
                "Hardcoded API secret or password assignment",
                "Static secret literals in config or code increase credential exposure risk.",
                "critical",
                path,
                idx + 1,
                &masked,
                "Replace hardcoded credential with an environment variable backed by project secrets.",
                &format!("{key_name} = std::env::var(\"{}\")?", key_name.to_ascii_uppercase()),
            ));
        }
    }
    out
}

// -------------------------------------------------------------------------------------------------
// 3. Container / Dockerfile scanning

pub fn scan_container_file(path: &str, content: &str) -> Vec<RawFinding> {
    let fname = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    if !(fname == "dockerfile" || fname == "containerfile" || fname.ends_with(".dockerfile")) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut has_non_root_user = false;
    let mut has_healthcheck = false;

    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let upper = t.to_ascii_uppercase();
        if upper.starts_with("FROM ") {
            let image = t[5..].split_whitespace().next().unwrap_or("");
            if !image.eq_ignore_ascii_case("scratch")
                && (image.ends_with(":latest") || (!image.contains(':') && !image.contains('@')))
            {
                out.push(make_finding(
                    "container",
                    "bytewharf-container",
                    "CTR-TAG-001",
                    "CWE-1188",
                    "Container base image uses unpinned or :latest tag",
                    "Floating tags make image builds non-reproducible and risk pulling vulnerable upgrades unexpectedly.",
                    "medium",
                    path,
                    idx + 1,
                    t,
                    "Pin the base image to an explicit version tag or SHA-256 digest.",
                    "FROM cgr.dev/chainguard/static:latest@sha256:<digest>",
                ));
            }
        } else if upper.starts_with("USER ") {
            let u = t[5..].trim();
            if u == "root" || u == "0" {
                out.push(make_finding(
                    "container",
                    "bytewharf-container",
                    "CTR-ROOT-001",
                    "CWE-250",
                    "Container image explicitly sets USER root",
                    "Running container workloads as UID 0 expands container breakout blast radius.",
                    "high",
                    path,
                    idx + 1,
                    t,
                    "Switch to an unprivileged non-root UID (e.g. USER 65532).",
                    "USER 65532:65532",
                ));
            } else {
                has_non_root_user = true;
            }
        } else if upper.starts_with("HEALTHCHECK ") {
            has_healthcheck = true;
        } else if (upper.starts_with("ENV ") || upper.starts_with("ARG "))
            && (upper.contains("PASSWORD=")
                || upper.contains("SECRET=")
                || upper.contains("TOKEN=")
                || upper.contains("API_KEY="))
        {
            out.push(make_finding(
                "container",
                "bytewharf-container",
                "CTR-ENV-001",
                "CWE-798",
                "Sensitive secret baked into container ENV or ARG layer",
                "ENV and ARG instructions are permanently readable in image history metadata.",
                "critical",
                path,
                idx + 1,
                "ENV/ARG ****=****",
                "Pass runtime secrets via Kubernetes Secrets or build-time BuildKit --secret mounts.",
                "RUN --mount=type=secret,id=token ...",
            ));
        } else if upper.starts_with("RUN ")
            && (t.contains("curl ") || t.contains("wget "))
            && t.contains("| sh")
        {
            out.push(make_finding(
                "container",
                "bytewharf-container",
                "CTR-PIPE-001",
                "CWE-494",
                "Remote installer script piped directly into shell without checksum verification",
                "Piping curl/wget output into sh bypasses integrity checks.",
                "high",
                path,
                idx + 1,
                t,
                "Download artifact, verify SHA-256 checksum, then execute.",
                "RUN curl -fsSL <url> -o installer && echo '<sha256>  installer' | sha256sum -c -",
            ));
        }
    }

    if !has_non_root_user {
        out.push(make_finding(
            "container",
            "bytewharf-container",
            "CTR-NOUSER-001",
            "CWE-250",
            "Dockerfile omits non-root USER instruction",
            "Containers without an explicit non-root USER execute as root by default.",
            "high",
            path,
            1,
            "missing USER directive",
            "Add a dedicated non-root USER instruction prior to ENTRYPOINT/CMD.",
            "USER 10001:10001",
        ));
    }
    if !has_healthcheck {
        out.push(make_finding(
            "container",
            "bytewharf-container",
            "CTR-HEALTH-001",
            "CWE-693",
            "Dockerfile does not define a HEALTHCHECK probe",
            "Defining a HEALTHCHECK helps container orchestrators detect wedged processes.",
            "low",
            path,
            1,
            "missing HEALTHCHECK",
            "Add a HEALTHCHECK CMD checking the service's /healthz endpoint.",
            "HEALTHCHECK --interval=30s CMD curl -f http://localhost:8080/healthz || exit 1",
        ));
    }
    out
}

// -------------------------------------------------------------------------------------------------
// 4. Infrastructure as Code scanning (Terraform, Docker Compose, CloudFormation)

pub fn scan_iac(path: &str, content: &str) -> Vec<RawFinding> {
    let low = path.to_ascii_lowercase();
    let is_tf = low.ends_with(".tf") || low.ends_with(".tfvars");
    let is_compose = low.contains("docker-compose")
        || low.ends_with("compose.yaml")
        || low.ends_with("compose.yml");
    let is_cfn = content.contains("AWSTemplateFormatVersion");
    if !(is_tf || is_compose || is_cfn) {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        if t.contains("0.0.0.0/0") || t.contains("::/0") {
            out.push(make_finding(
                "iac",
                "bytewharf-iac",
                "IAC-NET-001",
                "CWE-284",
                "Security group or firewall rule allows unrestricted public ingress (0.0.0.0/0)",
                "Allowing 0.0.0.0/0 exposes internal management or data ports to the public internet.",
                "critical",
                path,
                idx + 1,
                t,
                "Restrict cidr_blocks to corporate VPN / VPC subnets.",
                "cidr_blocks = [\"10.0.0.0/8\"]",
            ));
        }
        if t.contains("public-read") || t.contains("public-read-write") {
            out.push(make_finding(
                "iac",
                "bytewharf-iac",
                "IAC-S3-001",
                "CWE-732",
                "Storage bucket configured with public-read / public-read-write ACL",
                "Public object storage ACLs risk unintentional data exposure.",
                "high",
                path,
                idx + 1,
                t,
                "Set ACL to private and enable public access block.",
                "acl = \"private\"",
            ));
        }
        if (t.contains("encrypted") && t.contains("false"))
            || t.contains("storage_encrypted = false")
        {
            out.push(make_finding(
                "iac",
                "bytewharf-iac",
                "IAC-ENC-001",
                "CWE-311",
                "Infrastructure storage volume or database encryption disabled",
                "Unencrypted disks and databases violate data-at-rest compliance controls.",
                "high",
                path,
                idx + 1,
                t,
                "Enable encryption at rest using provider-managed or KMS keys.",
                "encrypted = true",
            ));
        }
        if t.contains("\"*\"")
            && (t.contains("Action") || t.contains("actions") || t.contains("Resource"))
        {
            out.push(make_finding(
                "iac",
                "bytewharf-iac",
                "IAC-IAM-001",
                "CWE-269",
                "Wildcard IAM permission or resource policy detected",
                "Using '*' in IAM Action or Resource grants unrestricted administrative blast radius.",
                "critical",
                path,
                idx + 1,
                t,
                "Scope IAM actions and resource ARNs to least privilege.",
                "actions = [\"s3:GetObject\", \"s3:PutObject\"]",
            ));
        }
        if is_compose && (t.contains("privileged: true") || t.contains("/var/run/docker.sock")) {
            out.push(make_finding(
                "iac",
                "bytewharf-iac",
                "IAC-COMPOSE-001",
                "CWE-250",
                "Container service configured as privileged or mounting host Docker socket",
                "Privileged containers or docker.sock mounts grant effective root access to the host.",
                "critical",
                path,
                idx + 1,
                t,
                "Remove privileged: true and avoid mounting /var/run/docker.sock.",
                "privileged: false",
            ));
        }
    }
    out
}

// -------------------------------------------------------------------------------------------------
// 5. Kubernetes manifest security scanning

pub fn scan_kubernetes(path: &str, content: &str) -> Vec<RawFinding> {
    let low = path.to_ascii_lowercase();
    if !(low.ends_with(".yaml") || low.ends_with(".yml")) {
        return Vec::new();
    }
    if !(content.contains("apiVersion:") && content.contains("kind:")) {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        if t == "privileged: true"
            || t == "hostNetwork: true"
            || t == "hostPID: true"
            || t == "hostIPC: true"
        {
            out.push(make_finding(
                "kubernetes",
                "bytewharf-k8s",
                "K8S-PRIV-001",
                "CWE-250",
                format!("Kubernetes workload uses unsafe host-level isolation break ({t})").as_str(),
                "Privileged pods and host namespaces allow container escape onto the underlying Kubernetes node.",
                "critical",
                path,
                idx + 1,
                t,
                "Set privileged: false and disable hostNetwork/hostPID/hostIPC.",
                "securityContext:\n  privileged: false\n  allowPrivilegeEscalation: false",
            ));
        }
        if t == "allowPrivilegeEscalation: true" || t == "runAsUser: 0" {
            out.push(make_finding(
                "kubernetes",
                "bytewharf-k8s",
                "K8S-ESCAL-001",
                "CWE-269",
                format!("Kubernetes container allows root or privilege escalation ({t})").as_str(),
                "Allowing privilege escalation or UID 0 violates Restricted Pod Security Standards.",
                "high",
                path,
                idx + 1,
                t,
                "Enforce runAsNonRoot: true and allowPrivilegeEscalation: false.",
                "securityContext:\n  runAsNonRoot: true\n  allowPrivilegeEscalation: false",
            ));
        }
        if t.contains("SYS_ADMIN")
            || t.contains("NET_ADMIN")
            || (t.contains("- ALL") && content.contains("add:"))
        {
            out.push(make_finding(
                "kubernetes",
                "bytewharf-k8s",
                "K8S-CAP-001",
                "CWE-250",
                "Kubernetes container adds dangerous Linux kernel capabilities",
                "Capabilities such as SYS_ADMIN or ALL allow broad host kernel manipulation.",
                "high",
                path,
                idx + 1,
                t,
                "Drop all Linux capabilities and add only minimal required capabilities.",
                "capabilities:\n  drop: [\"ALL\"]",
            ));
        }
        if t.starts_with("hostPath:") {
            out.push(make_finding(
                "kubernetes",
                "bytewharf-k8s",
                "K8S-HOSTPATH-001",
                "CWE-552",
                "Kubernetes Pod mounts sensitive host filesystem via hostPath",
                "hostPath mounts expose node filesystems across tenant workloads.",
                "high",
                path,
                idx + 1,
                t,
                "Use PersistentVolumeClaim, ConfigMap, or emptyDir volumes instead of hostPath.",
                "emptyDir: {}",
            ));
        }
    }

    if (content.contains("kind: Deployment") || content.contains("kind: Pod"))
        && !content.contains("runAsNonRoot: true")
    {
        out.push(make_finding(
            "kubernetes",
            "bytewharf-k8s",
            "K8S-NONROOT-001",
            "CWE-250",
            "Kubernetes workload omits runAsNonRoot: true enforcement",
            "Without runAsNonRoot: true, images built as root can run privileged inside containers.",
            "medium",
            path,
            1,
            "missing runAsNonRoot: true",
            "Add securityContext.runAsNonRoot: true at pod or container level.",
            "securityContext:\n  runAsNonRoot: true",
        ));
    }
    if (content.contains("kind: Deployment") || content.contains("kind: Pod"))
        && !content.contains("limits:")
    {
        out.push(make_finding(
            "kubernetes",
            "bytewharf-k8s",
            "K8S-LIMITS-001",
            "CWE-770",
            "Kubernetes container omits CPU/memory resource limits",
            "Containers without resource limits can exhaust node CPU and memory (noisy neighbor / DoS).",
            "low",
            path,
            1,
            "missing resources.limits",
            "Set explicit resources.requests and resources.limits on every container.",
            "resources:\n  limits:\n    cpu: \"500m\"\n    memory: \"256Mi\"",
        ));
    }

    out
}

// -------------------------------------------------------------------------------------------------
// 6. License compliance scanning

pub fn scan_licenses(components: &[Component], denied_licenses: &[String]) -> Vec<RawFinding> {
    let default_denied: BTreeSet<String> = if denied_licenses.is_empty() {
        [
            "GPL-3.0",
            "GPL-3.0-only",
            "AGPL-3.0",
            "AGPL-3.0-only",
            "SSPL-1.0",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    } else {
        denied_licenses
            .iter()
            .map(|s| s.to_ascii_uppercase())
            .collect()
    };

    let mut out = Vec::new();
    for c in components {
        if c.license.is_empty() {
            continue;
        }
        let upper = c.license.to_ascii_uppercase();
        let matched = default_denied
            .iter()
            .any(|d| upper.contains(&d.to_ascii_uppercase()));
        if matched {
            let fp = fingerprint_of(&["license", &c.ecosystem, &c.name, &c.version, &c.license]);
            let (score, tier, _) = score_priority("high", "license", true, false);
            out.push(RawFinding {
                fingerprint: fp,
                category: "license".into(),
                scanner: "bytewharf-license".into(),
                rule_id: "LIC-POLICY-001".into(),
                cwe_or_cve: c.license.clone(),
                title: format!("Denied dependency license {} on {} {}", c.license, c.name, c.version),
                description: "Dependency license matches the organization or project's restricted/copyleft license policy.".into(),
                severity: "high".into(),
                priority_score: score,
                priority_tier: tier.into(),
                file_path: c.origin.clone(),
                start_line: 1,
                end_line: 1,
                snippet: format!("{}@{} ({})", c.name, c.version, c.license),
                component_name: c.name.clone(),
                component_version: c.version.clone(),
                license_id: c.license.clone(),
                fixed_version: String::new(),
                remediation_summary: "Replace dependency with a permissive alternative (MIT/Apache-2.0/BSD) or obtain legal exception.".into(),
                remediation_patch: String::new(),
            });
        }
    }
    out
}

// -------------------------------------------------------------------------------------------------
// 7. SARIF v2.1.0 Parser (STO external tool integration)

pub fn parse_sarif(
    scanner_fallback: &str,
    category_fallback: &str,
    doc: &Value,
) -> Vec<RawFinding> {
    let mut out = Vec::new();
    let Some(runs) = doc.get("runs").and_then(|v| v.as_array()) else {
        return out;
    };
    for run in runs {
        let tool_name = run
            .pointer("/tool/driver/name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(scanner_fallback);
        let Some(results) = run.get("results").and_then(|v| v.as_array()) else {
            continue;
        };
        for r in results {
            let rule_id = r
                .get("ruleId")
                .and_then(|v| v.as_str())
                .unwrap_or("SARIF-RULE")
                .to_string();
            let msg = r
                .pointer("/message/text")
                .and_then(|v| v.as_str())
                .unwrap_or(&rule_id)
                .to_string();
            let level = r.get("level").and_then(|v| v.as_str()).unwrap_or("warning");
            let severity = match level {
                "error" => "high",
                "warning" => "medium",
                "note" => "low",
                _ => "info",
            };
            let sev_override = r.pointer("/properties/security-severity").and_then(|v| {
                v.as_f64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            });
            let sev = match sev_override {
                Some(s) if s >= 9.0 => "critical",
                Some(s) if s >= 7.0 => "high",
                Some(s) if s >= 4.0 => "medium",
                Some(s) if s > 0.0 => "low",
                _ => severity,
            };
            let loc = r.pointer("/locations/0/physicalLocation");
            let path = loc
                .and_then(|l| l.pointer("/artifactLocation/uri"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let line = loc
                .and_then(|l| l.pointer("/region/startLine"))
                .and_then(|v| v.as_i64())
                .unwrap_or(1);
            let snippet = loc
                .and_then(|l| l.pointer("/region/snippet/text"))
                .and_then(|v| v.as_str())
                .unwrap_or(&msg)
                .to_string();
            let category = r
                .pointer("/properties/category")
                .and_then(|v| v.as_str())
                .unwrap_or(category_fallback);
            let norm_cat = match category {
                "sast" | "sca" | "container" | "iac" | "kubernetes" | "secret" | "license" => {
                    category
                }
                _ => "sast",
            };
            out.push(make_finding(
                norm_cat,
                tool_name,
                &rule_id,
                "",
                &msg,
                &msg,
                sev,
                &path,
                line.max(0) as usize,
                &snippet,
                "Review finding and apply scanner remediation guidance.",
                "",
            ));
        }
    }
    out
}

// -------------------------------------------------------------------------------------------------
// 8. Compliance reporting (SOC 2, ISO 27001, OWASP Top 10, NIST 800-53, PCI-DSS)

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceControl {
    pub control_id: String,
    pub title: String,
    pub status: String,
    pub open_findings_count: usize,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceEvaluation {
    pub framework: String,
    pub overall_status: String,
    pub pass_rate: f64,
    pub controls_passed: i64,
    pub controls_total: i64,
    pub controls: Vec<ComplianceControl>,
}

pub fn evaluate_compliance(
    framework: &str,
    open_by_category: &BTreeMap<String, usize>,
    open_secrets: usize,
    active_policy_count: usize,
    completed_scans_count: usize,
) -> ComplianceEvaluation {
    let sum = |cats: &[&str]| -> usize {
        cats.iter()
            .map(|c| open_by_category.get(*c).copied().unwrap_or(0))
            .sum()
    };

    let defs: Vec<(&str, &str, usize, &str)> = match framework {
        "soc2" => vec![
            (
                "CC6.1",
                "Logical Access & Secret Credential Protection",
                open_secrets,
                "Zero exposed credentials in source repositories",
            ),
            (
                "CC7.1",
                "System & Application Vulnerability Scanning",
                usize::from(completed_scans_count == 0),
                "Automated STO security scans executed on project code/dependencies",
            ),
            (
                "CC7.2",
                "Anomaly & Misconfiguration Detection (IaC/K8s/Container)",
                sum(&["iac", "kubernetes", "container"]),
                "No unresolved high-risk infrastructure or container misconfigurations",
            ),
            (
                "CC8.1",
                "Change Management & Security Policy Gate Enforcement",
                usize::from(active_policy_count == 0) + sum(&["sast", "sca"]),
                "Active security policies + zero critical open SAST/SCA vulnerabilities",
            ),
        ],
        "iso27001" => vec![
            (
                "A.8.25",
                "Secure Development Life Cycle (SAST)",
                sum(&["sast"]),
                "Static application security findings resolved",
            ),
            (
                "A.8.28",
                "Secure Coding & Secret Management",
                open_secrets,
                "No plaintext keys or tokens committed",
            ),
            (
                "A.8.8",
                "Management of Technical Vulnerabilities (SCA/Container)",
                sum(&["sca", "container"]),
                "Open dependency and container CVEs remediated",
            ),
            (
                "A.8.9",
                "Configuration Management (IaC & Kubernetes)",
                sum(&["iac", "kubernetes"]),
                "Infrastructure and Kubernetes manifests hardenend",
            ),
        ],
        "owasp-top10" => vec![
            (
                "A01:2021",
                "Broken Access Control & IAM/K8s Privilege",
                sum(&["iac", "kubernetes"]),
                "IAM wildcards and privileged pods eliminated",
            ),
            (
                "A02:2021",
                "Cryptographic Failures & Leaked Secrets",
                open_secrets + sum(&["sast"]),
                "Strong crypto, TLS verification, and secret hygiene",
            ),
            (
                "A03:2021",
                "Injection (SQLi / CMDi / XSS)",
                sum(&["sast"]),
                "No open static injection findings",
            ),
            (
                "A06:2021",
                "Vulnerable and Outdated Components",
                sum(&["sca", "container"]),
                "Vulnerable dependencies and base images upgraded",
            ),
        ],
        "nist-800-53" => vec![
            (
                "CM-6",
                "Configuration Settings (IaC / Container / K8s)",
                sum(&["iac", "kubernetes", "container"]),
                "Hardened baseline configuration checks passing",
            ),
            (
                "IA-5",
                "Authenticator Management (Secrets)",
                open_secrets,
                "Zero exposed API keys or private keys",
            ),
            (
                "RA-5",
                "Vulnerability Monitoring and Scanning",
                usize::from(completed_scans_count == 0) + sum(&["sca"]),
                "Continuous vulnerability scans + open CVE count",
            ),
            (
                "SA-11",
                "Developer Testing and Evaluation (SAST & Policies)",
                usize::from(active_policy_count == 0) + sum(&["sast"]),
                "Static analysis + enforceable gate policies",
            ),
        ],
        "pci-dss" => vec![
            (
                "Req 2.2",
                "Secure System & Kubernetes Configuration Standards",
                sum(&["kubernetes", "iac", "container"]),
                "No insecure network ingress or privileged workloads",
            ),
            (
                "Req 3.5",
                "Protect Stored Credentials & Keys",
                open_secrets,
                "Zero exposed keys, passwords, or payment secrets",
            ),
            (
                "Req 6.2",
                "Bespoke & Custom Software Security (SAST)",
                sum(&["sast"]),
                "No open SQLi, CMDi, or XSS findings",
            ),
            (
                "Req 6.3",
                "Security Vulnerabilities & Third-Party Components",
                sum(&["sca", "license"]),
                "SCA CVEs and license checks compliant",
            ),
        ],
        _ => vec![],
    };

    let controls: Vec<ComplianceControl> = defs
        .into_iter()
        .map(|(id, title, count, ev)| ComplianceControl {
            control_id: id.to_string(),
            title: title.to_string(),
            status: if count == 0 {
                "pass".into()
            } else {
                "fail".into()
            },
            open_findings_count: count,
            evidence: ev.to_string(),
        })
        .collect();

    let total = controls.len() as i64;
    let passed = controls.iter().filter(|c| c.status == "pass").count() as i64;
    let pass_rate = if total == 0 {
        100.0
    } else {
        (passed as f64 / total as f64) * 100.0
    };
    let overall_status = if passed == total {
        "compliant"
    } else if passed > 0 {
        "partial"
    } else {
        "non_compliant"
    }
    .to_string();

    ComplianceEvaluation {
        framework: framework.to_string(),
        overall_status,
        pass_rate,
        controls_passed: passed,
        controls_total: total,
        controls,
    }
}

pub fn render_compliance_markdown(eval: &ComplianceEvaluation, project_slug: &str) -> String {
    let mut md = format!(
        "# Security Compliance Report: {}\n\n- **Project:** `{}`\n- **Overall Status:** `{}`\n- **Pass Rate:** `{:.1}%` ({}/{})\n\n| Control | Title | Status | Open Findings | Evidence |\n|---|---|---|---|---|\n",
        eval.framework.to_ascii_uppercase(),
        project_slug,
        eval.overall_status,
        eval.pass_rate,
        eval.controls_passed,
        eval.controls_total,
    );
    for c in &eval.controls {
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            c.control_id, c.title, c.status, c.open_findings_count, c.evidence
        ));
    }
    md
}

pub fn build_sarif_export(project_slug: &str, findings: &[Value]) -> Value {
    json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Bytewharf Security Orchestrator",
                    "informationUri": "https://bytewharf.dev",
                    "version": "1.0.0"
                }
            },
            "properties": { "project": project_slug },
            "results": findings,
        }]
    })
}
