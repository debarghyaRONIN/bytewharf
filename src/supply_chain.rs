//! Supply-chain building blocks that need no server state: reading dependency lockfiles and
//! bills of materials, comparing versions, reading OSV advisories, scoring CVSS vectors, and
//! the DSSE signing format used for attestations.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

// -------------------------------------------------------------------------------------------------
// Components

/// One dependency found in a lockfile or a bill of materials.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    /// Advisory ecosystem name: npm, PyPI, crates.io, Go, Maven, NuGet, RubyGems, Packagist,
    /// or empty when unknown.
    pub ecosystem: String,
    /// The package name as the ecosystem writes it (Maven: `group:artifact`).
    pub name: String,
    pub version: String,
    pub purl: String,
    pub license: String,
    /// The file it was read from.
    pub origin: String,
}

impl Component {
    fn new(ecosystem: &str, name: &str, version: &str, origin: &str) -> Component {
        let name = name.trim();
        let version = version.trim().trim_start_matches('=');
        Component {
            ecosystem: ecosystem.to_string(),
            name: name.to_string(),
            version: version.to_string(),
            purl: purl(ecosystem, name, version),
            license: String::new(),
            origin: origin.to_string(),
        }
    }
}

/// Percent-encodes the characters a purl segment may not hold.
fn purl_part(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The package URL of a component.
pub fn purl(ecosystem: &str, name: &str, version: &str) -> String {
    let (kind, path) = match ecosystem {
        "npm" => match name.strip_prefix('@').and_then(|n| n.split_once('/')) {
            Some((scope, n)) => (
                "npm",
                format!("{}/{}", purl_part(&format!("@{scope}")), purl_part(n)),
            ),
            None => ("npm", purl_part(name)),
        },
        "PyPI" => ("pypi", purl_part(&normalize_name("PyPI", name))),
        "crates.io" => ("cargo", purl_part(name)),
        "Go" => (
            "golang",
            name.split('/').map(purl_part).collect::<Vec<_>>().join("/"),
        ),
        "Maven" => match name.split_once(':') {
            Some((g, a)) => ("maven", format!("{}/{}", purl_part(g), purl_part(a))),
            None => ("maven", purl_part(name)),
        },
        "NuGet" => ("nuget", purl_part(name)),
        "RubyGems" => ("gem", purl_part(name)),
        "Packagist" => (
            "composer",
            name.split('/').map(purl_part).collect::<Vec<_>>().join("/"),
        ),
        _ => ("generic", purl_part(name)),
    };
    if version.is_empty() {
        format!("pkg:{kind}/{path}")
    } else {
        format!("pkg:{kind}/{path}@{}", purl_part(version))
    }
}

/// Reads a purl back into (ecosystem, name, version).
pub fn parse_purl(purl: &str) -> Option<(String, String, String)> {
    let rest = purl.strip_prefix("pkg:")?;
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (kind, path) = rest.split_once('/')?;
    let (path, version) = match path.rsplit_once('@') {
        Some((p, v)) if !p.is_empty() => (p, v),
        _ => (path, ""),
    };
    let decode = |s: &str| -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 3 <= bytes.len()
                && let Some(b) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(b);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let path = decode(path);
    let version = decode(version);
    let (ecosystem, name) = match kind.to_ascii_lowercase().as_str() {
        "npm" => ("npm", path),
        "pypi" => ("PyPI", path),
        "cargo" => ("crates.io", path),
        "golang" => ("Go", path),
        "maven" => ("Maven", path.replacen('/', ":", 1)),
        "nuget" => ("NuGet", path),
        "gem" => ("RubyGems", path),
        "composer" => ("Packagist", path),
        _ => ("", path),
    };
    Some((ecosystem.to_string(), name, version))
}

/// The name advisories are matched on.
pub fn normalize_name(ecosystem: &str, name: &str) -> String {
    let lower = name.trim().to_lowercase();
    if ecosystem == "PyPI" {
        let mut out = String::new();
        let mut sep = false;
        for c in lower.chars() {
            if matches!(c, '-' | '_' | '.') {
                sep = true;
            } else {
                if sep && !out.is_empty() {
                    out.push('-');
                }
                sep = false;
                out.push(c);
            }
        }
        out
    } else {
        lower
    }
}

/// The lockfiles and manifests components are read from, by file name.
pub const LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "requirements.txt",
    "poetry.lock",
    "Pipfile.lock",
    "go.mod",
    "Gemfile.lock",
    "composer.lock",
    "pom.xml",
    "packages.lock.json",
];

/// Whether a path in a repository is a file components can be read from.
pub fn is_lockfile(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    LOCKFILES.contains(&file) || (file.starts_with("requirements") && file.ends_with(".txt"))
}

/// Reads the components a lockfile lists. Unknown files and unreadable content give none.
pub fn parse_lockfile(path: &str, content: &str) -> Vec<Component> {
    let file = path.rsplit('/').next().unwrap_or(path);
    let mut out = match file {
        "Cargo.lock" => parse_toml_packages(content, "crates.io", path, true),
        "poetry.lock" => parse_toml_packages(content, "PyPI", path, false),
        "package-lock.json" | "npm-shrinkwrap.json" => parse_package_lock(content, path),
        "yarn.lock" => parse_yarn_lock(content, path),
        "Pipfile.lock" => parse_pipfile_lock(content, path),
        "go.mod" => parse_go_mod(content, path),
        "Gemfile.lock" => parse_gemfile_lock(content, path),
        "composer.lock" => parse_composer_lock(content, path),
        "pom.xml" => parse_pom(content, path),
        "packages.lock.json" => parse_nuget_lock(content, path),
        f if f.starts_with("requirements") && f.ends_with(".txt") => {
            parse_requirements(content, path)
        }
        _ => Vec::new(),
    };
    out.retain(|c| !c.name.is_empty());
    out.sort();
    out.dedup_by(|a, b| a.ecosystem == b.ecosystem && a.name == b.name && a.version == b.version);
    out
}

/// `[[package]]` tables with `name` and `version` keys (Cargo.lock, poetry.lock). With
/// `registry_only`, packages without a `source` (the workspace's own crates) are left out.
fn parse_toml_packages(
    content: &str,
    ecosystem: &str,
    origin: &str,
    registry_only: bool,
) -> Vec<Component> {
    let mut out = Vec::new();
    let mut current: Option<(String, String, bool)> = None;
    let flush = |c: &mut Option<(String, String, bool)>, out: &mut Vec<Component>| {
        if let Some((name, version, has_source)) = c.take()
            && (!registry_only || has_source)
        {
            out.push(Component::new(ecosystem, &name, &version, origin));
        }
    };
    let mut in_package = false;
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            flush(&mut current, &mut out);
            in_package = line == "[[package]]";
            if in_package {
                current = Some((String::new(), String::new(), false));
            }
            continue;
        }
        if !in_package {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"').to_string();
        if let Some(c) = current.as_mut() {
            match key.trim() {
                "name" => c.0 = value,
                "version" => c.1 = value,
                "source" => c.2 = true,
                _ => {}
            }
        }
    }
    flush(&mut current, &mut out);
    out
}

fn parse_package_lock(content: &str, origin: &str) -> Vec<Component> {
    let Ok(doc) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(packages) = doc.get("packages").and_then(Value::as_object) {
        for (path, p) in packages {
            let Some(name) = path
                .rsplit("node_modules/")
                .next()
                .filter(|_| path.contains("node_modules/"))
            else {
                continue;
            };
            if p.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let version = p.get("version").and_then(Value::as_str).unwrap_or_default();
            let mut c = Component::new("npm", name, version, origin);
            c.license = p
                .get("license")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            out.push(c);
        }
    } else if let Some(deps) = doc.get("dependencies").and_then(Value::as_object) {
        // Lockfile version 1: nested dependencies.
        fn walk(deps: &serde_json::Map<String, Value>, origin: &str, out: &mut Vec<Component>) {
            for (name, d) in deps {
                let version = d.get("version").and_then(Value::as_str).unwrap_or_default();
                out.push(Component::new("npm", name, version, origin));
                if let Some(nested) = d.get("dependencies").and_then(Value::as_object) {
                    walk(nested, origin, out);
                }
            }
        }
        walk(deps, origin, &mut out);
    }
    out
}

fn parse_yarn_lock(content: &str, origin: &str) -> Vec<Component> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for line in content.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            // `"@babel/core@^7.0.0", "@babel/core@^7.1.0":` or `lodash@^4.17.0:`
            let first = line
                .trim_end()
                .trim_end_matches(':')
                .split(',')
                .next()
                .unwrap_or_default();
            let spec = first.trim().trim_matches('"');
            let at = spec[1..].find('@').map(|i| i + 1);
            name = at.map(|i| spec[..i].to_string());
            continue;
        }
        let t = line.trim();
        if let Some(v) = t
            .strip_prefix("version ")
            .or_else(|| t.strip_prefix("version: "))
            && let Some(n) = name.take()
        {
            out.push(Component::new(
                "npm",
                &n,
                v.trim().trim_matches('"'),
                origin,
            ));
        }
    }
    out
}

fn parse_requirements(content: &str, origin: &str) -> Vec<Component> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let line = line.split(';').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some((name, version)) = line.split_once("==") {
            let name = name.split('[').next().unwrap_or_default();
            let version = version.split([',', ' ']).next().unwrap_or_default();
            out.push(Component::new("PyPI", name, version, origin));
        }
    }
    out
}

fn parse_pipfile_lock(content: &str, origin: &str) -> Vec<Component> {
    let Ok(doc) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        if let Some(deps) = doc.get(section).and_then(Value::as_object) {
            for (name, d) in deps {
                let v = d.get("version").and_then(Value::as_str).unwrap_or_default();
                out.push(Component::new(
                    "PyPI",
                    name,
                    v.trim_start_matches("=="),
                    origin,
                ));
            }
        }
    }
    out
}

fn parse_go_mod(content: &str, origin: &str) -> Vec<Component> {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in content.lines() {
        let line = line.split("//").next().unwrap_or_default().trim();
        if line.starts_with("require (") || line == "require(" {
            in_block = true;
            continue;
        }
        if in_block && line == ")" {
            in_block = false;
            continue;
        }
        let spec = if in_block {
            Some(line)
        } else {
            line.strip_prefix("require ")
        };
        if let Some(spec) = spec {
            let mut parts = spec.split_whitespace();
            if let (Some(m), Some(v)) = (parts.next(), parts.next()) {
                out.push(Component::new("Go", m, v, origin));
            }
        }
    }
    out
}

fn parse_gemfile_lock(content: &str, origin: &str) -> Vec<Component> {
    let mut out = Vec::new();
    let mut in_specs = false;
    for line in content.lines() {
        if !line.starts_with(' ') {
            in_specs = false;
            continue;
        }
        if line.trim() == "specs:" {
            in_specs = true;
            continue;
        }
        // Gems are indented four spaces; their own dependencies six.
        if in_specs
            && line.starts_with("    ")
            && !line.starts_with("     ")
            && let Some((name, rest)) = line.trim().split_once(" (")
        {
            out.push(Component::new(
                "RubyGems",
                name,
                rest.trim_end_matches(')'),
                origin,
            ));
        }
    }
    out
}

fn parse_composer_lock(content: &str, origin: &str) -> Vec<Component> {
    let Ok(doc) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["packages", "packages-dev"] {
        for p in doc
            .get(section)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
            let version = p.get("version").and_then(Value::as_str).unwrap_or_default();
            let mut c = Component::new("Packagist", name, version.trim_start_matches('v'), origin);
            c.license = p
                .get("license")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" OR ")
                })
                .unwrap_or_default();
            out.push(c);
        }
    }
    out
}

fn parse_pom(content: &str, origin: &str) -> Vec<Component> {
    use quick_xml::Reader;
    use quick_xml::events::Event;
    let mut reader = Reader::from_str(content);
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let (mut group, mut artifact, mut version) = (String::new(), String::new(), String::new());
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = e.local_name().into_inner().to_string();
                if tag == "dependency" {
                    group.clear();
                    artifact.clear();
                    version.clear();
                }
                stack.push(tag);
            }
            Ok(Event::End(_)) => {
                if stack.pop().as_deref() == Some("dependency")
                    && stack.last().map(String::as_str) == Some("dependencies")
                    && !artifact.is_empty()
                    && !version.is_empty()
                    && !version.contains("${")
                {
                    out.push(Component::new(
                        "Maven",
                        &format!("{group}:{artifact}"),
                        &version,
                        origin,
                    ));
                }
            }
            Ok(Event::Text(t)) => {
                let text = t.xml10_content().trim().to_string();
                let n = stack.len();
                if n >= 2 && stack[n - 2] == "dependency" {
                    match stack[n - 1].as_str() {
                        "groupId" => group = text,
                        "artifactId" => artifact = text,
                        "version" => version = text,
                        _ => {}
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    out
}

fn parse_nuget_lock(content: &str, origin: &str) -> Vec<Component> {
    let Ok(doc) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (_, deps) in doc
        .get("dependencies")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        for (name, d) in deps.as_object().into_iter().flatten() {
            if d.get("type").and_then(Value::as_str) == Some("Project") {
                continue;
            }
            let v = d
                .get("resolved")
                .and_then(Value::as_str)
                .unwrap_or_default();
            out.push(Component::new("NuGet", name, v, origin));
        }
    }
    out
}

// -------------------------------------------------------------------------------------------------
// Bills of materials

/// A CycloneDX 1.5 document for a subject and its components.
pub fn cyclonedx(
    subject: &str,
    version: &str,
    components: &[Component],
    timestamp: &str,
    serial: &str,
) -> Value {
    let comps: Vec<Value> = components
        .iter()
        .map(|c| {
            let (group, name) = match (c.ecosystem.as_str(), c.name.split_once(':')) {
                ("Maven", Some((g, a))) => (Some(g), a),
                _ => (None, c.name.as_str()),
            };
            let mut v = json!({
                "type": "library",
                "bom-ref": c.purl,
                "name": name,
                "version": c.version,
                "purl": c.purl,
            });
            if let Some(g) = group {
                v["group"] = json!(g);
            }
            if !c.license.is_empty() {
                v["licenses"] = json!([{ "expression": c.license }]);
            }
            v
        })
        .collect();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{serial}"),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{ "type": "application", "name": "bytewharf", "version": env!("CARGO_PKG_VERSION") }] },
            "component": { "type": "application", "name": subject, "version": version },
        },
        "components": comps,
    })
}

/// Which format an uploaded document is in, and the components it lists.
pub fn read_bom(doc: &Value) -> Result<(&'static str, Vec<Component>), String> {
    if doc.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        let mut out = Vec::new();
        fn walk(list: &[Value], out: &mut Vec<Component>) {
            for c in list {
                let name = c.get("name").and_then(Value::as_str).unwrap_or_default();
                let version = c.get("version").and_then(Value::as_str).unwrap_or_default();
                let purl_s = c.get("purl").and_then(Value::as_str).unwrap_or_default();
                let license = c
                    .get("licenses")
                    .and_then(Value::as_array)
                    .map(|ls| {
                        ls.iter()
                            .filter_map(|l| {
                                l.get("expression")
                                    .or_else(|| {
                                        l.get("license")
                                            .and_then(|x| x.get("id").or_else(|| x.get("name")))
                                    })
                                    .and_then(Value::as_str)
                            })
                            .collect::<Vec<_>>()
                            .join(" AND ")
                    })
                    .unwrap_or_default();
                let mut comp = match parse_purl(purl_s) {
                    Some((eco, n, v)) => Component {
                        ecosystem: eco,
                        name: n,
                        version: if v.is_empty() { version.to_string() } else { v },
                        purl: purl_s.to_string(),
                        license: String::new(),
                        origin: String::new(),
                    },
                    None => {
                        let group = c.get("group").and_then(Value::as_str).unwrap_or_default();
                        let full = if group.is_empty() {
                            name.to_string()
                        } else {
                            format!("{group}:{name}")
                        };
                        Component {
                            ecosystem: String::new(),
                            name: full,
                            version: version.to_string(),
                            purl: purl_s.to_string(),
                            license: String::new(),
                            origin: String::new(),
                        }
                    }
                };
                comp.license = license;
                if !comp.name.is_empty() {
                    out.push(comp);
                }
                if let Some(nested) = c.get("components").and_then(Value::as_array) {
                    walk(nested, out);
                }
            }
        }
        walk(
            doc.get("components")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]),
            &mut out,
        );
        return Ok(("cyclonedx", out));
    }
    if doc.get("spdxVersion").and_then(Value::as_str).is_some() {
        let described: BTreeSet<&str> = doc
            .get("documentDescribes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let mut out = Vec::new();
        for p in doc
            .get("packages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let id = p.get("SPDXID").and_then(Value::as_str).unwrap_or_default();
            if described.contains(id) {
                continue;
            }
            let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
            let version = p
                .get("versionInfo")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let purl_s = p
                .get("externalRefs")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find(|r| r.get("referenceType").and_then(Value::as_str) == Some("purl"))
                .and_then(|r| r.get("referenceLocator").and_then(Value::as_str))
                .unwrap_or_default();
            let license = ["licenseConcluded", "licenseDeclared"]
                .iter()
                .filter_map(|k| p.get(*k).and_then(Value::as_str))
                .find(|l| !matches!(*l, "NOASSERTION" | "NONE" | ""))
                .unwrap_or_default()
                .to_string();
            let (ecosystem, name, version) = match parse_purl(purl_s) {
                Some((e, n, v)) => (e, n, if v.is_empty() { version.to_string() } else { v }),
                None => (String::new(), name.to_string(), version.to_string()),
            };
            if name.is_empty() {
                continue;
            }
            out.push(Component {
                ecosystem,
                name,
                version,
                purl: purl_s.to_string(),
                license,
                origin: String::new(),
            });
        }
        return Ok(("spdx", out));
    }
    Err("the document is neither CycloneDX JSON (bomFormat) nor SPDX JSON (spdxVersion)".into())
}

// -------------------------------------------------------------------------------------------------
// Versions

/// A version split into its release numbers and what follows them.
#[derive(Debug, PartialEq, Eq)]
struct Version<'a> {
    release: Vec<u64>,
    /// A pre-release tag (sorts before the release), or empty.
    pre: &'a str,
    /// A post-release tag (sorts after the release), or empty.
    post: &'a str,
}

fn parse_version(v: &str) -> Version<'_> {
    let v = v.trim();
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    // Build metadata never affects order.
    let v = v.split('+').next().unwrap_or_default();
    let digits_end = v
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_digit() || *c == '.'))
        .map(|(i, _)| i)
        .unwrap_or(v.len());
    let release = v[..digits_end]
        .split('.')
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().unwrap_or(u64::MAX))
        .collect();
    let rest = v[digits_end..].trim_start_matches(['-', '.', '_']);
    let lower = rest.to_ascii_lowercase();
    let is_post = ["post", "p", "sp", "final", "ga", "release", "r"]
        .iter()
        .any(|t| {
            lower.starts_with(t)
                && lower[t.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| c.is_ascii_digit() || c == '.' || c == '-')
        })
        || rest.chars().next().is_some_and(|c| c.is_ascii_digit());
    if rest.is_empty() {
        Version {
            release,
            pre: "",
            post: "",
        }
    } else if is_post {
        Version {
            release,
            pre: "",
            post: rest,
        }
    } else {
        Version {
            release,
            pre: rest,
            post: "",
        }
    }
}

/// Compares dot- or dash-separated identifiers: numbers numerically, words alphabetically,
/// numbers before words.
fn compare_tags(a: &str, b: &str) -> Ordering {
    let split = |s: &str| -> Vec<String> {
        let mut parts = Vec::new();
        let mut cur = String::new();
        let mut digit = None;
        for c in s.chars() {
            if matches!(c, '.' | '-' | '_') {
                if !cur.is_empty() {
                    parts.push(std::mem::take(&mut cur));
                }
                digit = None;
                continue;
            }
            let d = c.is_ascii_digit();
            if digit.is_some_and(|x| x != d) && !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
            digit = Some(d);
            cur.push(c);
        }
        if !cur.is_empty() {
            parts.push(cur);
        }
        parts
    };
    let (pa, pb) = (split(a), split(b));
    for (x, y) in pa.iter().zip(&pb) {
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(i), Ok(j)) => i.cmp(&j),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase()),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    pa.len().cmp(&pb.len())
}

/// Orders two versions of the same package: release numbers first, then pre-releases before
/// the release and post-releases after it.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (va, vb) = (parse_version(a), parse_version(b));
    let n = va.release.len().max(vb.release.len());
    for i in 0..n {
        let x = va.release.get(i).copied().unwrap_or(0);
        let y = vb.release.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    let rank = |v: &Version| {
        if !v.pre.is_empty() {
            0
        } else if v.post.is_empty() {
            1
        } else {
            2
        }
    };
    match rank(&va).cmp(&rank(&vb)) {
        Ordering::Equal => {}
        o => return o,
    }
    if !va.pre.is_empty() {
        compare_tags(va.pre, vb.pre)
    } else {
        compare_tags(va.post, vb.post)
    }
}

/// An affected interval of versions: from `introduced` (inclusive; empty or "0" for every
/// version) up to `fixed` (exclusive) or `last_affected` (inclusive).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionRange {
    #[serde(default)]
    pub introduced: String,
    #[serde(default)]
    pub fixed: String,
    #[serde(default)]
    pub last_affected: String,
}

impl VersionRange {
    pub fn contains(&self, version: &str) -> bool {
        let introduced = self.introduced.trim();
        if !introduced.is_empty()
            && introduced != "0"
            && compare_versions(version, introduced) == Ordering::Less
        {
            return false;
        }
        if !self.fixed.is_empty() && compare_versions(version, &self.fixed) != Ordering::Less {
            return false;
        }
        if !self.last_affected.is_empty()
            && compare_versions(version, &self.last_affected) == Ordering::Greater
        {
            return false;
        }
        true
    }
}

/// Whether a version is affected by an advisory package entry.
/// The version that fixes `version`: the fix of the range it falls in, or else the lowest
/// fix above it; empty when none is known.
pub fn fixed_for(version: &str, ranges: &[VersionRange]) -> String {
    if let Some(r) = ranges
        .iter()
        .find(|r| !r.fixed.trim().is_empty() && r.contains(version))
    {
        return r.fixed.trim().to_string();
    }
    ranges
        .iter()
        .map(|r| r.fixed.trim())
        .filter(|f| !f.is_empty() && compare_versions(f, version) == Ordering::Greater)
        .min_by(|a, b| compare_versions(a, b))
        .unwrap_or_default()
        .to_string()
}

pub fn affected(version: &str, ranges: &[VersionRange], versions: &[String]) -> bool {
    if version.trim().is_empty() {
        return false;
    }
    let bare = |v: &str| v.trim().trim_start_matches(['v', 'V']).to_string();
    if versions.iter().any(|v| bare(v) == bare(version)) {
        return true;
    }
    ranges.iter().any(|r| r.contains(version))
}

// -------------------------------------------------------------------------------------------------
// Advisories

pub const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "unknown"];

/// Higher is worse.
pub fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// One package an advisory affects.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedPackage {
    pub ecosystem: String,
    /// Normalized for matching.
    pub name: String,
    pub ranges: Vec<VersionRange>,
    pub versions: Vec<String>,
    /// The lowest version that fixes it, when the advisory says.
    pub fixed_version: String,
}

/// An advisory read from an OSV record.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub details: String,
    pub severity: String,
    pub published: Option<i64>,
    pub modified: Option<i64>,
    pub withdrawn: bool,
    pub references: Vec<String>,
    pub packages: Vec<AffectedPackage>,
}

/// Milliseconds since the epoch for an RFC 3339 UTC time such as `2024-05-01T12:00:00Z`.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let time = time.trim_end_matches('Z');
    let time = time.split(['+']).next()?;
    let mut t = time.split(':');
    let h: i64 = t.next()?.parse().ok()?;
    let mi: i64 = t.next()?.parse().ok()?;
    let sec: f64 = t.next().unwrap_or("0").parse().ok()?;
    // Days from the civil date (Howard Hinnant's algorithm).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(((days * 86400 + h * 3600 + mi * 60) as f64 * 1000.0 + sec * 1000.0) as i64)
}

/// An RFC 3339 UTC time for milliseconds since the epoch.
pub fn rfc3339(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The OSV ecosystem name for one this server matches on.
fn canonical_ecosystem(e: &str) -> String {
    let base = e.split(':').next().unwrap_or(e);
    match base.to_ascii_lowercase().as_str() {
        "npm" => "npm",
        "pypi" => "PyPI",
        "crates.io" | "cargo" => "crates.io",
        "go" | "golang" => "Go",
        "maven" => "Maven",
        "nuget" => "NuGet",
        "rubygems" | "gem" => "RubyGems",
        "packagist" | "composer" => "Packagist",
        _ => base,
    }
    .to_string()
}

/// Reads one OSV record.
pub fn parse_osv(v: &Value) -> Result<Advisory, String> {
    let id = v
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    if id.is_empty() || id.len() > 100 {
        return Err("an advisory needs an id of at most 100 characters".into());
    }
    let strs = |key: &str| -> Vec<String> {
        v.get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    };
    let mut packages = Vec::new();
    let mut severity = v
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(Value::as_str)
        .map(word_severity);
    for a in v
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let pkg = a.get("package");
        let ecosystem = canonical_ecosystem(
            pkg.and_then(|p| p.get("ecosystem"))
                .and_then(Value::as_str)
                .unwrap_or_default(),
        );
        let name = pkg
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if name.is_empty() || ecosystem.is_empty() {
            continue;
        }
        let mut ranges = Vec::new();
        for r in a
            .get("ranges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if r.get("type").and_then(Value::as_str) == Some("GIT") {
                continue;
            }
            let mut current: Option<VersionRange> = None;
            for e in r
                .get("events")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(i) = e.get("introduced").and_then(Value::as_str) {
                    if let Some(c) = current.take() {
                        ranges.push(c);
                    }
                    current = Some(VersionRange {
                        introduced: i.to_string(),
                        ..Default::default()
                    });
                } else if let Some(f) = e.get("fixed").and_then(Value::as_str) {
                    let mut c = current.take().unwrap_or_default();
                    c.fixed = f.to_string();
                    ranges.push(c);
                } else if let Some(l) = e.get("last_affected").and_then(Value::as_str) {
                    let mut c = current.take().unwrap_or_default();
                    c.last_affected = l.to_string();
                    ranges.push(c);
                }
            }
            if let Some(c) = current.take() {
                ranges.push(c);
            }
        }
        let versions: Vec<String> = a
            .get("versions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        let fixed_version = ranges
            .iter()
            .filter(|r| !r.fixed.is_empty())
            .map(|r| r.fixed.clone())
            .min_by(|a, b| compare_versions(a, b))
            .unwrap_or_default();
        if severity.is_none() {
            severity = a
                .get("ecosystem_specific")
                .and_then(|d| d.get("severity"))
                .and_then(Value::as_str)
                .map(word_severity);
        }
        packages.push(AffectedPackage {
            name: normalize_name(&ecosystem, name),
            ecosystem,
            ranges,
            versions,
            fixed_version,
        });
    }
    let severity = severity.filter(|s| s != "unknown").or_else(|| {
        v.get("severity")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|s| s.get("score").and_then(Value::as_str))
            .filter_map(cvss3_base_score)
            .reduce(f64::max)
            .map(|score| score_severity(score).to_string())
    });
    Ok(Advisory {
        id,
        aliases: strs("aliases"),
        summary: v
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .chars()
            .take(500)
            .collect(),
        details: v
            .get("details")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .chars()
            .take(20_000)
            .collect(),
        severity: severity.unwrap_or_else(|| "unknown".into()),
        published: v
            .get("published")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339),
        modified: v
            .get("modified")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339),
        withdrawn: v.get("withdrawn").and_then(Value::as_str).is_some(),
        references: v
            .get("references")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|r| r.get("url").and_then(Value::as_str))
            .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
            .take(20)
            .map(str::to_string)
            .collect(),
        packages,
    })
}

/// Reads advisories from an upload: one OSV record, an array of them, or `{"vulns": [...]}`.
pub fn parse_osv_batch(v: &Value) -> Result<Vec<Advisory>, String> {
    let list: Vec<&Value> = match v {
        Value::Array(a) => a.iter().collect(),
        Value::Object(o) if o.contains_key("vulns") => o["vulns"]
            .as_array()
            .map(|a| a.iter().collect())
            .unwrap_or_default(),
        Value::Object(_) => vec![v],
        _ => return Err("expected an OSV record or a list of them".into()),
    };
    list.into_iter().map(parse_osv).collect()
}

fn word_severity(s: &str) -> String {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" | "important" => "high",
        "moderate" | "medium" => "medium",
        "low" | "minor" => "low",
        _ => "unknown",
    }
    .to_string()
}

fn score_severity(score: f64) -> &'static str {
    if score >= 9.0 {
        "critical"
    } else if score >= 7.0 {
        "high"
    } else if score >= 4.0 {
        "medium"
    } else if score > 0.0 {
        "low"
    } else {
        "unknown"
    }
}

/// The base score of a CVSS 3.0 or 3.1 vector, such as
/// `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8).
pub fn cvss3_base_score(vector: &str) -> Option<f64> {
    let rest = vector
        .strip_prefix("CVSS:3.1/")
        .or_else(|| vector.strip_prefix("CVSS:3.0/"))?;
    let mut m = std::collections::HashMap::new();
    for part in rest.split('/') {
        let (k, v) = part.split_once(':')?;
        m.insert(k, v);
    }
    let scope_changed = *m.get("S")? == "C";
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        Some(match *m.get(k)? {
            "H" => 0.56,
            "L" => 0.22,
            "N" => 0.0,
            _ => return None,
        })
    };
    let (c, i, a) = (cia("C")?, cia("I")?, cia("A")?);
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    // CVSS rounds up to one decimal.
    let int = (raw * 100_000.0).round() as i64;
    Some(if int % 10_000 == 0 {
        int as f64 / 100_000.0
    } else {
        ((int / 10_000) + 1) as f64 / 10.0
    })
}

// -------------------------------------------------------------------------------------------------
// Attestations

/// The DSSE payload type of in-toto statements.
pub const IN_TOTO_PAYLOAD: &str = "application/vnd.in-toto+json";
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const SLSA_PROVENANCE: &str = "https://slsa.dev/provenance/v1";
pub const CYCLONEDX_PREDICATE: &str = "https://cyclonedx.org/bom";
pub const VULNS_PREDICATE: &str = "https://in-toto.io/attestation/vulns/v0.1";

/// The bytes DSSE signs: its pre-authentication encoding of the payload.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

/// An in-toto statement about one subject. `digest` is `sha256:<hex>`.
pub fn statement(subject: &str, digest: &str, predicate_type: &str, predicate: Value) -> Value {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    json!({
        "_type": STATEMENT_TYPE,
        "subject": [{ "name": subject, "digest": { "sha256": hex } }],
        "predicateType": predicate_type,
        "predicate": predicate,
    })
}

/// A DSSE envelope with one signature.
pub fn envelope(payload: &[u8], key_id: &str, signature: &[u8]) -> Value {
    json!({
        "payloadType": IN_TOTO_PAYLOAD,
        "payload": STANDARD.encode(payload),
        "signatures": [{ "keyid": key_id, "sig": STANDARD.encode(signature) }],
    })
}

/// A key's id: the first 16 hex characters of the SHA-256 of the raw public key.
pub fn key_id(public: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(public))[..16].to_string()
}

/// A raw Ed25519 public key as a PEM SubjectPublicKeyInfo, for tools that verify offline.
pub fn ed25519_pem(public: &[u8; 32]) -> String {
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(public);
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(der)
    )
}

/// Normalizes a digest to `sha256:<64 lowercase hex>`.
pub fn normalize_digest(d: &str) -> Option<String> {
    let hex = d
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(d.trim())
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("sha256:{hex}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_order_like_package_managers() {
        use Ordering::*;
        assert_eq!(compare_versions("1.2.3", "1.2.10"), Less);
        assert_eq!(compare_versions("v1.2.0", "1.2"), Equal);
        assert_eq!(compare_versions("1.0.0-alpha", "1.0.0"), Less);
        assert_eq!(compare_versions("1.0.0-alpha.2", "1.0.0-alpha.10"), Less);
        assert_eq!(compare_versions("1.0.0-rc1", "1.0.0-beta3"), Greater);
        assert_eq!(compare_versions("2.0rc1", "2.0"), Less);
        assert_eq!(compare_versions("2.0.post1", "2.0"), Greater);
        assert_eq!(compare_versions("4.17.21", "4.17.20"), Greater);
        assert_eq!(compare_versions("1.0.0+build.5", "1.0.0"), Equal);
    }

    #[test]
    fn ranges_follow_osv_events() {
        let osv = json!({
            "id": "GHSA-test-0001",
            "summary": "Prototype pollution",
            "database_specific": { "severity": "HIGH" },
            "affected": [{
                "package": { "ecosystem": "npm", "name": "LoDash" },
                "ranges": [{ "type": "SEMVER", "events": [
                    { "introduced": "0" }, { "fixed": "4.17.21" },
                    { "introduced": "5.0.0" }, { "last_affected": "5.0.2" }
                ]}],
                "versions": ["3.0.0-legacy"]
            }]
        });
        let a = parse_osv(&osv).unwrap();
        assert_eq!(a.severity, "high");
        let p = &a.packages[0];
        assert_eq!(p.name, "lodash");
        assert_eq!(p.fixed_version, "4.17.21");
        assert!(affected("4.17.20", &p.ranges, &p.versions));
        assert!(!affected("4.17.21", &p.ranges, &p.versions));
        assert!(affected("5.0.2", &p.ranges, &p.versions));
        assert!(!affected("5.0.3", &p.ranges, &p.versions));
        assert!(affected("3.0.0-legacy", &p.ranges, &p.versions));
    }

    #[test]
    fn cvss_scores_match_the_specification() {
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L"),
            Some(1.8)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            Some(0.0)
        );
        let osv = json!({
            "id": "OSV-1",
            "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
            "affected": []
        });
        assert_eq!(parse_osv(&osv).unwrap().severity, "critical");
    }

    #[test]
    fn lockfiles_are_read() {
        let cargo = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let c = parse_lockfile("Cargo.lock", cargo);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].purl, "pkg:cargo/serde@1.0.200");

        let npm = r#"{"lockfileVersion":3,"packages":{"":{"name":"web"},"node_modules/lodash":{"version":"4.17.20","license":"MIT"},"node_modules/@babel/core":{"version":"7.24.0"},"node_modules/a/node_modules/lodash":{"version":"3.10.1"}}}"#;
        let c = parse_lockfile("web/package-lock.json", npm);
        let purls: Vec<&str> = c.iter().map(|c| c.purl.as_str()).collect();
        assert!(purls.contains(&"pkg:npm/%40babel/core@7.24.0"));
        assert!(purls.contains(&"pkg:npm/lodash@4.17.20"));
        assert!(purls.contains(&"pkg:npm/lodash@3.10.1"));

        let yarn = "# yarn lockfile v1\n\n\"@types/node@^20.0.0\", \"@types/node@^20.1.0\":\n  version \"20.11.5\"\n  resolved \"x\"\n\nleft-pad@^1.3.0:\n  version \"1.3.0\"\n";
        let c = parse_lockfile("yarn.lock", yarn);
        assert_eq!(c.len(), 2);
        assert!(
            c.iter()
                .any(|c| c.name == "@types/node" && c.version == "20.11.5")
        );

        let req = "# deps\nDjango==4.2.1  # web\nrequests[security]==2.31.0; python_version > '3.8'\n-r other.txt\nflask>=2\n";
        let c = parse_lockfile("requirements.txt", req);
        assert_eq!(c.len(), 2);
        assert!(c.iter().any(|c| c.purl == "pkg:pypi/django@4.2.1"));

        let gomod = "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n\tgolang.org/x/net v0.20.0 // indirect\n)\n\nrequire github.com/pkg/errors v0.9.1\n";
        let c = parse_lockfile("go.mod", gomod);
        assert_eq!(c.len(), 3);
        assert!(
            c.iter()
                .any(|c| c.purl == "pkg:golang/github.com/gin-gonic/gin@v1.9.1")
        );

        let gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n    rails (7.1.0)\n      rack (>= 2.2)\n\nPLATFORMS\n  ruby\n";
        let c = parse_lockfile("Gemfile.lock", gem);
        assert_eq!(c.len(), 2);

        let pom = "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency><dependency><groupId>x</groupId><artifactId>y</artifactId><version>${y.version}</version></dependency></dependencies></project>";
        let c = parse_lockfile("pom.xml", pom);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "org.apache.logging.log4j:log4j-core");
        assert_eq!(
            c[0].purl,
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        );

        let composer =
            r#"{"packages":[{"name":"monolog/monolog","version":"v3.5.0","license":["MIT"]}]}"#;
        let c = parse_lockfile("composer.lock", composer);
        assert_eq!(c[0].purl, "pkg:composer/monolog/monolog@3.5.0");

        let nuget = r#"{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.1"},"Lib":{"type":"Project"}}}}"#;
        let c = parse_lockfile("packages.lock.json", nuget);
        assert_eq!(c.len(), 1);
        assert!(is_lockfile("src/requirements-dev.txt"));
        assert!(!is_lockfile("README.md"));
    }

    #[test]
    fn boms_round_trip() {
        let comps = parse_lockfile("requirements.txt", "Django==4.2.1\n");
        let doc = cyclonedx(
            "app",
            "abc123",
            &comps,
            "2026-01-01T00:00:00Z",
            "00000000-0000-0000-0000-000000000000",
        );
        let (format, back) = read_bom(&doc).unwrap();
        assert_eq!(format, "cyclonedx");
        assert_eq!(back[0].ecosystem, "PyPI");
        assert_eq!(back[0].name, "django");
        assert_eq!(back[0].version, "4.2.1");

        let spdx = json!({
            "spdxVersion": "SPDX-2.3",
            "documentDescribes": ["SPDXRef-root"],
            "packages": [
                { "SPDXID": "SPDXRef-root", "name": "app" },
                { "SPDXID": "SPDXRef-1", "name": "log4j-core", "versionInfo": "2.14.1", "licenseConcluded": "Apache-2.0",
                  "externalRefs": [{ "referenceType": "purl", "referenceLocator": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }] }
            ]
        });
        let (format, comps) = read_bom(&spdx).unwrap();
        assert_eq!(format, "spdx");
        assert_eq!(comps.len(), 1);
        assert_eq!(comps[0].name, "org.apache.logging.log4j:log4j-core");
        assert_eq!(comps[0].license, "Apache-2.0");
        assert!(read_bom(&json!({"x": 1})).is_err());
    }

    #[test]
    fn dsse_encoding_and_keys() {
        assert_eq!(pae("t", b"ab"), b"DSSEv1 1 t 2 ab");
        assert_eq!(
            normalize_digest(&"A".repeat(64)),
            Some(format!("sha256:{}", "a".repeat(64)))
        );
        assert_eq!(normalize_digest("sha256:xyz"), None);
        let pem = ed25519_pem(&[7; 32]);
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA"));
        assert_eq!(key_id(&[7; 32]).len(), 16);
        assert_eq!(parse_rfc3339("1970-01-02T00:00:00Z"), Some(86_400_000));
        let ranges = vec![
            VersionRange {
                introduced: "0.6.3".into(),
                fixed: "0.6.14".into(),
                last_affected: String::new(),
            },
            VersionRange {
                introduced: "1.0.0".into(),
                fixed: "1.6.1".into(),
                last_affected: String::new(),
            },
        ];
        assert_eq!(fixed_for("1.6.0", &ranges), "1.6.1");
        assert_eq!(fixed_for("0.6.5", &ranges), "0.6.14");
        assert_eq!(fixed_for("2.0.0", &ranges), "");
        assert_eq!(rfc3339(1_709_209_800_500), "2024-02-29T12:30:00Z");
        assert_eq!(
            parse_rfc3339(&rfc3339(1_797_425_068_000)),
            Some(1_797_425_068_000)
        );
        assert_eq!(
            parse_rfc3339("2024-02-29T12:30:00.5Z"),
            Some(1_709_209_800_500)
        );
    }
}
