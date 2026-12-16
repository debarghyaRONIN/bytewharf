//! Pure-Rust package archive writers (`.tgz`, `.zip`), normalization rules, and Helm chart
//! validation, linting, dependency extraction, and packaging.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn tar_header(name: &str, size: u64) -> [u8; 512] {
    let (prefix, rel) = if name.len() <= 100 {
        ("", name)
    } else {
        let split = name
            .char_indices()
            .filter(|(i, c)| *c == '/' && name.len() - i - 1 <= 100 && *i <= 155)
            .map(|(i, _)| i)
            .next_back()
            .unwrap_or(0);
        if split > 0 {
            (&name[..split], &name[split + 1..])
        } else {
            ("", &name[..name.len().min(100)])
        }
    };
    let mut h = [0u8; 512];
    let put = |h: &mut [u8; 512], at: usize, v: &[u8]| h[at..at + v.len()].copy_from_slice(v);
    put(&mut h, 0, rel.as_bytes());
    put(&mut h, 100, b"0000644\0");
    put(&mut h, 108, b"0000000\0");
    put(&mut h, 116, b"0000000\0");
    put(&mut h, 124, format!("{size:011o}\0").as_bytes());
    put(&mut h, 136, b"00000000000\0");
    put(&mut h, 148, b"        ");
    h[156] = b'0';
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    if !prefix.is_empty() {
        put(&mut h, 345, prefix.as_bytes());
    }
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    put(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    h
}

/// Builds an RFC 1952 GZIP stream wrapping an uncompressed ustar `.tar` archive.
pub fn pack_tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, data) in entries {
        tar.extend_from_slice(&tar_header(name, data.len() as u64));
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);

    let mut gz = Vec::with_capacity(tar.len() + 64);
    gz.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    let chunks: Vec<&[u8]> = if tar.is_empty() {
        vec![&[]]
    } else {
        tar.chunks(65_535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        gz.push(u8::from(is_last));
        let len = chunk.len() as u16;
        let nlen = !len;
        gz.extend_from_slice(&len.to_le_bytes());
        gz.extend_from_slice(&nlen.to_le_bytes());
        gz.extend_from_slice(chunk);
    }
    gz.extend_from_slice(&crc32(&tar).to_le_bytes());
    gz.extend_from_slice(&(tar.len() as u32).to_le_bytes());
    gz
}

/// Builds a standard STORED (method 0) ZIP archive cleanly in pure Rust.
pub fn pack_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;
        let nlen = name.len() as u16;

        // Local file header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        // Central directory entry.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&nlen.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of central directory record.
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn normalize_pypi(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelmDependency {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub repository: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelmLintResult {
    pub valid: bool,
    pub chart_name: String,
    pub version: String,
    pub description: String,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub dependencies: Vec<HelmDependency>,
}

fn valid_semver(s: &str) -> bool {
    let core = s
        .trim()
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// Validates and lints a Helm chart (`Chart.yaml`, `values.yaml`, and `templates/*`).
pub fn lint_helm_chart(
    chart_yaml: &str,
    values_yaml: &str,
    templates: &[(String, String)],
) -> HelmLintResult {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut chart_name = String::new();
    let mut version = String::new();
    let mut description = String::new();
    let mut dependencies = Vec::new();

    let parsed: Value = match serde_yaml_ng::from_str::<serde_yaml_ng::Value>(chart_yaml)
        .ok()
        .and_then(|v| serde_json::to_value(v).ok())
    {
        Some(v) if v.is_object() => v,
        _ => {
            return HelmLintResult {
                valid: false,
                chart_name,
                version,
                description,
                errors: vec!["Chart.yaml must be a valid YAML mapping".into()],
                warnings,
                dependencies,
            };
        }
    };

    let api_ver = parsed
        .get("apiVersion")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !matches!(api_ver, "v1" | "v2") {
        errors.push("Chart.yaml apiVersion must be v1 or v2".into());
    }
    chart_name = parsed
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if chart_name.is_empty()
        || !chart_name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        errors.push("Chart.yaml name must be lowercase alphanumeric/hyphen".into());
    }
    version = parsed
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !valid_semver(&version) {
        errors.push(format!(
            "Chart.yaml version {version:?} must be SemVer2 (e.g. 1.0.0)"
        ));
    }
    description = parsed
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if description.is_empty() {
        warnings.push("Chart.yaml should include a description".into());
    }
    if parsed.get("appVersion").is_none() {
        warnings.push("Chart.yaml should set appVersion".into());
    }
    if parsed
        .get("maintainers")
        .and_then(|m| m.as_array())
        .is_none_or(|m| m.is_empty())
    {
        warnings.push("Chart.yaml has no maintainers listed".into());
    }

    if let Some(deps) = parsed.get("dependencies").and_then(|d| d.as_array()) {
        for (i, d) in deps.iter().enumerate() {
            let dn = d.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let dv = d.get("version").and_then(|v| v.as_str()).unwrap_or("");
            let dr = d.get("repository").and_then(|v| v.as_str()).unwrap_or("");
            if dn.is_empty() || dv.is_empty() {
                errors.push(format!("dependencies[{i}] missing name or version"));
            } else {
                dependencies.push(HelmDependency {
                    name: dn.to_string(),
                    version: dv.to_string(),
                    repository: dr.to_string(),
                });
            }
        }
    }

    if !values_yaml.trim().is_empty()
        && serde_yaml_ng::from_str::<serde_yaml_ng::Value>(values_yaml).is_err()
    {
        errors.push("values.yaml is not valid YAML".into());
    } else if values_yaml.trim().is_empty() {
        warnings.push("values.yaml is empty".into());
    }

    for (path, content) in templates {
        let opens = content.matches("{{").count();
        let closes = content.matches("}}").count();
        if opens != closes {
            errors.push(format!(
                "template {path}: unbalanced Go template delimiters ({{{{ / }}}})"
            ));
        }
    }

    HelmLintResult {
        valid: errors.is_empty(),
        chart_name,
        version,
        description,
        errors,
        warnings,
        dependencies,
    }
}

pub fn package_helm_chart(
    chart_name: &str,
    chart_yaml: &str,
    values_yaml: &str,
    templates: &[(String, String)],
) -> Vec<u8> {
    let mut paths: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{chart_name}/Chart.yaml"),
            chart_yaml.as_bytes().to_vec(),
        ),
        (
            format!("{chart_name}/values.yaml"),
            values_yaml.as_bytes().to_vec(),
        ),
    ];
    for (p, body) in templates {
        let clean = p.trim_start_matches('/').trim_start_matches("templates/");
        paths.push((
            format!("{chart_name}/templates/{clean}"),
            body.as_bytes().to_vec(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = paths
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    pack_tgz(&refs)
}
