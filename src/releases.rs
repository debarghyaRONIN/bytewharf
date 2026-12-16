//! Release management engine: SemVer validation, automated categorized release notes
//! generation, calendar freeze checks, and change impact scoring.

use serde_json::{Value, json};

pub fn validate_semver(version: &str) -> Result<String, String> {
    let trimmed = version.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.parse::<u64>().is_err()) {
        return Err(format!(
            "'{version}' is not valid SemVer (expected e.g. v1.2.3)"
        ));
    }
    Ok(format!("v{trimmed}"))
}

/// Generates categorized Markdown release notes from commit subjects or PR titles & artifacts.
pub fn generate_release_notes(
    version: &str,
    previous_version: &str,
    commit_messages: &[String],
    artifacts: &[Value],
) -> String {
    let mut features = Vec::new();
    let mut fixes = Vec::new();
    let mut breaking = Vec::new();
    let mut other = Vec::new();

    for msg in commit_messages {
        let first = msg.lines().next().unwrap_or("").trim();
        if first.is_empty() {
            continue;
        }
        let lower = first.to_ascii_lowercase();
        if lower.contains("breaking") || lower.contains("!:") {
            breaking.push(first.to_string());
        } else if lower.starts_with("feat") {
            features.push(first.to_string());
        } else if lower.starts_with("fix") || lower.starts_with("bug") {
            fixes.push(first.to_string());
        } else {
            other.push(first.to_string());
        }
    }

    let mut md = format!("# Release {version}\n");
    if !previous_version.is_empty() {
        md.push_str(&format!(
            "\nComparing changes since `{previous_version}`.\n"
        ));
    }
    let section = |title: &str, items: &[String], out: &mut String| {
        if !items.is_empty() {
            out.push_str(&format!("\n## {title}\n"));
            for item in items {
                out.push_str(&format!("- {item}\n"));
            }
        }
    };
    section("Breaking Changes", &breaking, &mut md);
    section("Features", &features, &mut md);
    section("Bug Fixes", &fixes, &mut md);
    section("Other Changes", &other, &mut md);

    if !artifacts.is_empty() {
        md.push_str("\n## Associated Artifacts\n");
        for a in artifacts {
            let kind = a.get("kind").and_then(|v| v.as_str()).unwrap_or("artifact");
            let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
            let digest = a.get("digest").and_then(|v| v.as_str()).unwrap_or("");
            md.push_str(&format!("- `{kind}` **{name}** {digest}\n"));
        }
    }
    md
}

/// Computes change impact blast-radius score (0..100) + risk tier (`low`|`medium`|`high`|`critical`).
pub fn analyze_change_impact(
    tier1_services_affected: i64,
    dependency_edges_affected: i64,
    open_incidents: i64,
    open_critical_vulns: i64,
    changed_files_count: i64,
) -> (f64, Value) {
    let mut score = (changed_files_count.min(40) as f64) * 0.5
        + (tier1_services_affected.min(10) as f64) * 12.0
        + (dependency_edges_affected.min(10) as f64) * 4.0
        + (open_incidents.min(5) as f64) * 15.0
        + (open_critical_vulns.min(5) as f64) * 10.0;
    score = (score.clamp(0.0, 100.0) * 100.0).round() / 100.0;
    let risk = match score {
        s if s >= 75.0 => "critical",
        s if s >= 50.0 => "high",
        s if s >= 25.0 => "medium",
        _ => "low",
    };
    (
        score,
        json!({
            "riskLevel": risk,
            "impactScore": score,
            "tier1ServicesAffected": tier1_services_affected,
            "dependencyEdgesAffected": dependency_edges_affected,
            "openIncidents": open_incidents,
            "openCriticalVulns": open_critical_vulns,
            "changedFilesCount": changed_files_count,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_semver_generates_notes_and_analyzes_impact() {
        assert_eq!(validate_semver("1.4.2").unwrap(), "v1.4.2");
        assert!(validate_semver("not-semver").is_err());

        let notes = generate_release_notes(
            "v1.4.2",
            "v1.4.1",
            &[
                "feat: add release calendar".into(),
                "fix: freeze window check".into(),
                "feat!: drop legacy v0 flag".into(),
            ],
            &[json!({ "kind": "oci", "name": "app:1.4.2", "digest": "sha256:abc" })],
        );
        assert!(notes.contains("## Features"));
        assert!(notes.contains("## Bug Fixes"));
        assert!(notes.contains("## Breaking Changes"));
        assert!(notes.contains("app:1.4.2"));

        let (score, rep) = analyze_change_impact(2, 3, 1, 0, 12);
        assert!(score >= 50.0);
        assert_eq!(rep["riskLevel"], "high");
    }
}
