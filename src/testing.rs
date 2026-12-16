//! Testing and quality engine: failure signature normalization & root-cause analysis,
//! LCOV/Cobertura/JSON coverage parsing, API response & JSONPath validation, and DOM/UI/a11y
//! inspection helpers for browser & E2E suites.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use quick_xml::Reader;
use quick_xml::events::Event;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

static RE_UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
        .expect("uuid regex")
});
static RE_HEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)0x[0-9a-f]{4,}").expect("hex regex"));
static RE_TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?").expect("ts regex")
});
static RE_NUMBERS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").expect("num regex"));
static RE_TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("title regex"));
static RE_IMG_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<img\b([^>]*)>").expect("img regex"));

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageFileEntry {
    pub path: String,
    pub lines_total: i64,
    pub lines_covered: i64,
    pub branches_total: i64,
    pub branches_covered: i64,
    pub functions_total: i64,
    pub functions_covered: i64,
    pub line_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedCoverage {
    pub format: String,
    pub lines_total: i64,
    pub lines_covered: i64,
    pub branches_total: i64,
    pub branches_covered: i64,
    pub functions_total: i64,
    pub functions_covered: i64,
    pub line_pct: f64,
    pub branch_pct: f64,
    pub function_pct: f64,
    pub files: Vec<CoverageFileEntry>,
}

fn pct(covered: i64, total: i64) -> f64 {
    if total <= 0 {
        100.0
    } else {
        ((covered as f64 / total as f64) * 10000.0).round() / 100.0
    }
}

/// Normalizes an arbitrary test failure message into a deterministic cluster signature (SHA-256
/// prefix + normalized summary) so identical root causes across commits cluster together.
pub fn normalize_failure_signature(test_name: &str, message: &str) -> String {
    let cleaned = RE_UUID.replace_all(message, "<uuid>");
    let cleaned = RE_TIMESTAMP.replace_all(&cleaned, "<ts>");
    let cleaned = RE_HEX.replace_all(&cleaned, "<hex>");
    let cleaned = RE_NUMBERS.replace_all(&cleaned, "<n>");
    let first_line = cleaned
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("unknown failure");
    let canonical = format!("{test_name}::{first_line}");
    let digest = Sha256::digest(canonical.as_bytes());
    hex::encode(&digest[..8])
}

/// Classifies a test failure into a root-cause category and actionable remediation hint.
pub fn classify_failure(message: &str, hint_kind: Option<&str>) -> (&'static str, &'static str) {
    let lower = message.to_ascii_lowercase();
    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("deadline elapsed")
    {
        return (
            "timeout",
            "Increase suite timeout, verify environment readiness, or eliminate blocking async waits.",
        );
    }
    if lower.contains("connection refused")
        || lower.contains("dns")
        || lower.contains("tcp connect")
        || lower.contains("ssrf")
    {
        return (
            "connection_error",
            "Verify test environment provisioning, service health check, and target URL reachability.",
        );
    }
    if lower.contains("401")
        || lower.contains("403")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
    {
        return (
            "auth_failure",
            "Refresh test environment credentials/tokens or verify RBAC permissions for the test actor.",
        );
    }
    if lower.contains("selector")
        || lower.contains("locator")
        || lower.contains("element not found")
        || lower.contains("missing dom")
    {
        return (
            "selector_missing",
            "Stabilize UI selectors with data-testid attributes or wait for async state hydration.",
        );
    }
    if lower.contains("a11y") || lower.contains("accessibility") || lower.contains("alt=") {
        return (
            "a11y_violation",
            "Add missing semantic attributes (alt text, html lang, page title, ARIA labels).",
        );
    }
    if lower.contains("http 5") || lower.contains("status 50") || lower.contains("internal server")
    {
        return (
            "http_5xx",
            "Inspect backend service logs and database migrations in the provisioned test environment.",
        );
    }
    if lower.contains("visual") || lower.contains("snapshot diff") {
        return (
            "visual_diff",
            "Review responsive UI screenshot diff or approve updated visual baseline if intentional.",
        );
    }
    if matches!(hint_kind, Some("api" | "e2e" | "ui" | "browser"))
        && (lower.contains("expected") || lower.contains("assert") || lower.contains("mismatch"))
    {
        return (
            "assertion_mismatch",
            "Compare expected response contract/DOM state against recent commits on this branch.",
        );
    }
    if lower.contains("expected") || lower.contains("assert") || lower.contains("status ") {
        (
            "assertion_mismatch",
            "Inspect assertion diff and bisect against the first failing commit SHA.",
        )
    } else {
        (
            "runtime_error",
            "Review full execution trace and environment variables captured on this run.",
        )
    }
}

/// Parses coverage reports in `lcov`, `cobertura` (XML), or `json` format.
pub fn parse_coverage_report(format: &str, payload: &str) -> Result<ParsedCoverage, String> {
    match format.trim().to_ascii_lowercase().as_str() {
        "lcov" => parse_lcov(payload),
        "cobertura" | "xml" => parse_cobertura(payload),
        "json" => parse_json_coverage(payload),
        other => Err(format!("unsupported coverage format '{other}'")),
    }
}

fn parse_lcov(payload: &str) -> Result<ParsedCoverage, String> {
    #[derive(Default)]
    struct LcovAcc {
        path: Option<String>,
        lf: i64,
        lh: i64,
        brf: i64,
        brh: i64,
        fnf: i64,
        fnh: i64,
        da_total: i64,
        da_hit: i64,
    }
    impl LcovAcc {
        fn flush(&mut self, files: &mut Vec<CoverageFileEntry>) {
            if let Some(path) = self.path.take() {
                let lt = if self.lf > 0 { self.lf } else { self.da_total };
                let lc = if self.lf > 0 { self.lh } else { self.da_hit };
                files.push(CoverageFileEntry {
                    path,
                    lines_total: lt,
                    lines_covered: lc,
                    branches_total: self.brf,
                    branches_covered: self.brh,
                    functions_total: self.fnf,
                    functions_covered: self.fnh,
                    line_pct: pct(lc, lt),
                });
            }
            *self = Self::default();
        }
    }

    let mut files = Vec::new();
    let mut acc = LcovAcc::default();

    for raw_line in payload.lines() {
        let line = raw_line.trim();
        if let Some(path) = line.strip_prefix("SF:") {
            acc.path = Some(path.trim().to_string());
        } else if let Some(val) = line.strip_prefix("LF:") {
            acc.lf = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("LH:") {
            acc.lh = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("BRF:") {
            acc.brf = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("BRH:") {
            acc.brh = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("FNF:") {
            acc.fnf = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("FNH:") {
            acc.fnh = val.trim().parse().unwrap_or(0);
        } else if let Some(da) = line.strip_prefix("DA:") {
            if let Some((_, hits_s)) = da.split_once(',') {
                acc.da_total += 1;
                if hits_s.trim().parse::<i64>().unwrap_or(0) > 0 {
                    acc.da_hit += 1;
                }
            }
        } else if line == "end_of_record" {
            acc.flush(&mut files);
        }
    }
    acc.flush(&mut files);

    if files.is_empty() {
        return Err("no LCOV file records found (expected SF: / end_of_record)".into());
    }
    Ok(aggregate_coverage("lcov", files))
}

fn parse_cobertura(payload: &str) -> Result<ParsedCoverage, String> {
    let mut reader = Reader::from_str(payload);
    reader.config_mut().trim_text(true);
    let mut files: BTreeMap<String, CoverageFileEntry> = BTreeMap::new();
    let mut cur_class: Option<String> = None;
    let mut top_line_rate: Option<f64> = None;
    let mut top_branch_rate: Option<f64> = None;
    let mut top_lines_valid: Option<i64> = None;
    let mut top_lines_covered: Option<i64> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                let name = e.name().as_ref().to_string();
                match name.as_str() {
                    "coverage" => {
                        for attr in e.attributes().flatten() {
                            let k = attr.key.as_ref();
                            let v = attr.value.as_ref();
                            match k {
                                "line-rate" => top_line_rate = v.parse().ok(),
                                "branch-rate" => top_branch_rate = v.parse().ok(),
                                "lines-valid" => top_lines_valid = v.parse().ok(),
                                "lines-covered" => top_lines_covered = v.parse().ok(),
                                _ => {}
                            }
                        }
                    }
                    "class" => {
                        let mut filename = String::new();
                        let mut cname = String::new();
                        for attr in e.attributes().flatten() {
                            let k = attr.key.as_ref();
                            let v = attr.value.as_ref();
                            if k == "filename" {
                                filename = v.to_string();
                            } else if k == "name" {
                                cname = v.to_string();
                            }
                        }
                        let path = if filename.is_empty() { cname } else { filename };
                        if !path.is_empty() {
                            files
                                .entry(path.clone())
                                .or_insert_with(|| CoverageFileEntry {
                                    path: path.clone(),
                                    lines_total: 0,
                                    lines_covered: 0,
                                    branches_total: 0,
                                    branches_covered: 0,
                                    functions_total: 0,
                                    functions_covered: 0,
                                    line_pct: 100.0,
                                });
                            cur_class = Some(path);
                        }
                    }
                    "line" => {
                        if let Some(ref path) = cur_class
                            && let Some(entry) = files.get_mut(path)
                        {
                            let mut hits = 0i64;
                            let mut is_branch = false;
                            let mut cond_cov = String::new();
                            for attr in e.attributes().flatten() {
                                let k = attr.key.as_ref();
                                let v = attr.value.as_ref();
                                match k {
                                    "hits" => hits = v.parse().unwrap_or(0),
                                    "branch" => is_branch = v.eq_ignore_ascii_case("true"),
                                    "condition-coverage" => cond_cov = v.to_string(),
                                    _ => {}
                                }
                            }
                            entry.lines_total += 1;
                            if hits > 0 {
                                entry.lines_covered += 1;
                            }
                            if is_branch {
                                // condition-coverage looks like "50% (1/2)"
                                if let Some(paren) = cond_cov.split('(').nth(1)
                                    && let Some(inner) = paren.split(')').next()
                                    && let Some((c_s, t_s)) = inner.split_once('/')
                                {
                                    entry.branches_covered +=
                                        c_s.trim().parse::<i64>().unwrap_or(0);
                                    entry.branches_total += t_s.trim().parse::<i64>().unwrap_or(0);
                                } else {
                                    entry.branches_total += 2;
                                    if hits > 0 {
                                        entry.branches_covered += 1;
                                    }
                                }
                            }
                        }
                    }
                    "method" => {
                        if let Some(ref path) = cur_class
                            && let Some(entry) = files.get_mut(path)
                        {
                            let mut hits = 0i64;
                            for attr in e.attributes().flatten() {
                                if attr.key.as_ref() == "hits" {
                                    hits = attr.value.as_ref().parse().unwrap_or(0);
                                }
                            }
                            entry.functions_total += 1;
                            if hits > 0 {
                                entry.functions_covered += 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                if e.name().as_ref() == "class" {
                    cur_class = None;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("invalid Cobertura XML: {e}")),
            _ => {}
        }
    }

    let mut list: Vec<CoverageFileEntry> = files
        .into_values()
        .map(|mut f| {
            f.line_pct = pct(f.lines_covered, f.lines_total);
            f
        })
        .collect();

    if list.is_empty() {
        if let (Some(lt), Some(lc)) = (top_lines_valid, top_lines_covered) {
            return Ok(ParsedCoverage {
                format: "cobertura".into(),
                lines_total: lt,
                lines_covered: lc,
                branches_total: 0,
                branches_covered: 0,
                functions_total: 0,
                functions_covered: 0,
                line_pct: pct(lc, lt),
                branch_pct: (top_branch_rate.unwrap_or(1.0) * 10000.0).round() / 100.0,
                function_pct: 100.0,
                files: Vec::new(),
            });
        }
        if let Some(lr) = top_line_rate {
            return Ok(ParsedCoverage {
                format: "cobertura".into(),
                lines_total: 100,
                lines_covered: (lr * 100.0).round() as i64,
                branches_total: 0,
                branches_covered: 0,
                functions_total: 0,
                functions_covered: 0,
                line_pct: (lr * 10000.0).round() / 100.0,
                branch_pct: (top_branch_rate.unwrap_or(1.0) * 10000.0).round() / 100.0,
                function_pct: 100.0,
                files: Vec::new(),
            });
        }
        return Err("no Cobertura coverage classes or summary attributes found".into());
    }

    list.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(aggregate_coverage("cobertura", list))
}

fn parse_json_coverage(payload: &str) -> Result<ParsedCoverage, String> {
    let val: Value =
        serde_json::from_str(payload).map_err(|e| format!("invalid coverage JSON: {e}"))?;
    let mut files = Vec::new();
    if let Some(arr) = val.get("files").and_then(|v| v.as_array()) {
        for item in arr {
            let path = item
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let lt = item.get("linesTotal").and_then(|v| v.as_i64()).unwrap_or(0);
            let lc = item
                .get("linesCovered")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let bt = item
                .get("branchesTotal")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let bc = item
                .get("branchesCovered")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let ft = item
                .get("functionsTotal")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let fc = item
                .get("functionsCovered")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            files.push(CoverageFileEntry {
                path,
                lines_total: lt,
                lines_covered: lc,
                branches_total: bt,
                branches_covered: bc,
                functions_total: ft,
                functions_covered: fc,
                line_pct: pct(lc, lt),
            });
        }
    }
    if !files.is_empty() {
        return Ok(aggregate_coverage("json", files));
    }

    // Fallback: summary-only JSON object or Istanbul coverage-summary.json
    let lt = val.get("linesTotal").and_then(|v| v.as_i64()).unwrap_or(0);
    let lc = val
        .get("linesCovered")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if lt > 0 {
        let bt = val
            .get("branchesTotal")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let bc = val
            .get("branchesCovered")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let ft = val
            .get("functionsTotal")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let fc = val
            .get("functionsCovered")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        return Ok(ParsedCoverage {
            format: "json".into(),
            lines_total: lt,
            lines_covered: lc,
            branches_total: bt,
            branches_covered: bc,
            functions_total: ft,
            functions_covered: fc,
            line_pct: pct(lc, lt),
            branch_pct: pct(bc, bt),
            function_pct: pct(fc, ft),
            files: Vec::new(),
        });
    }

    Err("JSON coverage payload must include non-empty 'files' or 'linesTotal'".into())
}

fn aggregate_coverage(format: &str, files: Vec<CoverageFileEntry>) -> ParsedCoverage {
    let mut lt = 0i64;
    let mut lc = 0i64;
    let mut bt = 0i64;
    let mut bc = 0i64;
    let mut ft = 0i64;
    let mut fc = 0i64;
    for f in &files {
        lt += f.lines_total;
        lc += f.lines_covered;
        bt += f.branches_total;
        bc += f.branches_covered;
        ft += f.functions_total;
        fc += f.functions_covered;
    }
    ParsedCoverage {
        format: format.to_string(),
        lines_total: lt,
        lines_covered: lc,
        branches_total: bt,
        branches_covered: bc,
        functions_total: ft,
        functions_covered: fc,
        line_pct: pct(lc, lt),
        branch_pct: pct(bc, bt),
        function_pct: pct(fc, ft),
        files,
    }
}

/// Extracts a nested field using dot/bracket paths such as `data.items[0].id` or `ok`.
pub fn extract_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let trimmed = path.trim().trim_start_matches("$.");
    if trimmed.is_empty() || trimmed == "$" {
        return Some(root);
    }
    let mut cur = root;
    for seg in trimmed.split('.') {
        if let Some((key, rest)) = seg.split_once('[') {
            if !key.is_empty() {
                cur = cur.get(key)?;
            }
            let idx_str = rest.trim_end_matches(']');
            let idx: usize = idx_str.parse().ok()?;
            cur = cur.get(idx)?;
        } else {
            cur = cur.get(seg)?;
        }
    }
    Some(cur)
}

/// Evaluates JSONPath + substring + regex + status + latency assertions for an API test step.
pub fn validate_api_assertions(
    status: u16,
    duration_ms: i64,
    headers: &[(String, String)],
    body_text: &str,
    spec: &Value,
) -> Result<Value, String> {
    if let Some(expected_status) = spec.get("expectedStatus").and_then(|v| v.as_u64())
        && status as u64 != expected_status
    {
        return Err(format!(
            "HTTP status mismatch: expected {expected_status}, got {status}"
        ));
    }
    if let Some(max_ms) = spec.get("maxLatencyMs").and_then(|v| v.as_i64())
        && duration_ms > max_ms
    {
        return Err(format!(
            "timeout/latency budget exceeded: {duration_ms}ms > {max_ms}ms"
        ));
    }
    if let Some(exp_headers) = spec.get("expectedHeaders").and_then(|v| v.as_object()) {
        for (hk, hv) in exp_headers {
            let expected = hv.as_str().unwrap_or("");
            let found = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(hk))
                .map(|(_, v)| v.as_str());
            match found {
                Some(actual) if actual.contains(expected) => {}
                Some(actual) => {
                    return Err(format!(
                        "header '{hk}' assertion mismatch: expected '{expected}', got '{actual}'"
                    ));
                }
                None => return Err(format!("header '{hk}' missing from response")),
            }
        }
    }
    if let Some(contains) = spec.get("bodyContains").and_then(|v| v.as_str())
        && !body_text.contains(contains)
    {
        return Err(format!("expected response body to contain '{contains}'"));
    }
    if let Some(pattern) = spec.get("bodyRegex").and_then(|v| v.as_str()) {
        let re = Regex::new(pattern).map_err(|e| format!("invalid bodyRegex: {e}"))?;
        if !re.is_match(body_text) {
            return Err(format!("response body did not match regex '{pattern}'"));
        }
    }
    if let Some(json_checks) = spec.get("jsonAssertions").and_then(|v| v.as_array())
        && !json_checks.is_empty()
    {
        let parsed: Value = serde_json::from_str(body_text)
            .map_err(|e| format!("expected JSON body for jsonAssertions: {e}"))?;
        for check in json_checks {
            let path = check.get("path").and_then(|v| v.as_str()).unwrap_or("$");
            let actual = extract_json_path(&parsed, path)
                .ok_or_else(|| format!("JSON assertion path '{path}' not found in response"))?;
            if let Some(eq) = check.get("equals")
                && actual != eq
            {
                return Err(format!(
                    "JSON path '{path}' assertion mismatch: expected {eq}, got {actual}"
                ));
            }
            if let Some(contains) = check.get("contains").and_then(|v| v.as_str()) {
                let hay = actual
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| actual.to_string());
                if !hay.contains(contains) {
                    return Err(format!(
                        "JSON path '{path}' expected substring '{contains}', got '{hay}'"
                    ));
                }
            }
        }
    }
    Ok(json!({
        "status": status,
        "durationMs": duration_ms,
        "bytes": body_text.len(),
    }))
}

/// Evaluates UI / Browser DOM & accessibility assertions on fetched or fixture HTML.
pub fn evaluate_browser_html(html: &str, step: &Value) -> Result<Value, String> {
    let mut checks_passed = Vec::new();
    let lower = html.to_ascii_lowercase();

    if let Some(title_sub) = step.get("assertTitleContains").and_then(|v| v.as_str()) {
        let title = RE_TITLE
            .captures(html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        if !title
            .to_ascii_lowercase()
            .contains(&title_sub.to_ascii_lowercase())
        {
            return Err(format!(
                "browser assertion failed: expected <title> to contain '{title_sub}', got '{title}'"
            ));
        }
        checks_passed.push(format!("title contains '{title_sub}'"));
    }

    if let Some(text) = step.get("assertText").and_then(|v| v.as_str()) {
        if !html.contains(text) {
            return Err(format!(
                "browser assertion failed: expected visible text '{text}'"
            ));
        }
        checks_passed.push(format!("text '{text}' visible"));
    }

    if let Some(sel) = step.get("assertSelector").and_then(|v| v.as_str()) {
        let matched = selector_matches_html(html, &lower, sel);
        if !matched {
            return Err(format!("selector '{sel}' element not found in DOM"));
        }
        checks_passed.push(format!("selector '{sel}' present"));
    }

    if step
        .get("checkAccessibility")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        if !lower.contains("<title") {
            return Err("accessibility (a11y) violation: missing <title> element".into());
        }
        if lower.contains("<html") && !lower.contains("lang=") {
            return Err("accessibility (a11y) violation: <html> missing lang attribute".into());
        }
        for cap in RE_IMG_TAG.captures_iter(html) {
            let attrs = cap
                .get(1)
                .map(|m| m.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !attrs.contains("alt=") {
                return Err("accessibility (a11y) violation: <img> missing alt= attribute".into());
            }
        }
        checks_passed.push("accessibility audit passed".into());
    }

    Ok(json!({
        "checksPassed": checks_passed,
        "htmlBytes": html.len(),
    }))
}

fn selector_matches_html(html: &str, lower: &str, selector: &str) -> bool {
    let s = selector.trim();
    if let Some(id) = s.strip_prefix('#') {
        return lower.contains(&format!("id=\"{}\"", id.to_ascii_lowercase()))
            || lower.contains(&format!("id='{}'", id.to_ascii_lowercase()));
    }
    if let Some(cls) = s.strip_prefix('.') {
        return lower.contains(&cls.to_ascii_lowercase());
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return html.contains(inner);
    }
    let tag = s.to_ascii_lowercase();
    lower.contains(&format!("<{tag}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_signatures_and_classifies_failures() {
        let s1 = normalize_failure_signature(
            "checkout_flow",
            "Request 550e8400-e29b-41d4-a716-446655440000 timed out after 5000ms at 2026-12-16T10:00:00Z",
        );
        let s2 = normalize_failure_signature(
            "checkout_flow",
            "Request 11111111-2222-3333-4444-555555555555 timed out after 7200ms at 2026-12-16T11:30:00Z",
        );
        assert_eq!(s1, s2);
        let (cat, _) = classify_failure(
            "element not found for selector #submit-btn",
            Some("browser"),
        );
        assert_eq!(cat, "selector_missing");
    }

    #[test]
    fn parses_lcov_and_cobertura_reports() {
        let lcov = "\
SF:src/app.rs\nDA:1,3\nDA:2,0\nLF:10\nLH:8\nBRF:4\nBRH:3\nFNF:2\nFNH:2\nend_of_record\n\
SF:src/lib.rs\nLF:10\nLH:10\nend_of_record\n";
        let cov = parse_coverage_report("lcov", lcov).unwrap();
        assert_eq!(cov.lines_total, 20);
        assert_eq!(cov.lines_covered, 18);
        assert_eq!(cov.line_pct, 90.0);
        assert_eq!(cov.branch_pct, 75.0);

        let xml = r#"<coverage line-rate="0.85">
          <packages><package><classes>
            <class filename="web/App.tsx">
              <lines>
                <line number="1" hits="2" branch="false"/>
                <line number="2" hits="0" branch="true" condition-coverage="50% (1/2)"/>
              </lines>
            </class>
          </classes></package></packages>
        </coverage>"#;
        let cob = parse_coverage_report("cobertura", xml).unwrap();
        assert_eq!(cob.lines_total, 2);
        assert_eq!(cob.lines_covered, 1);
        assert_eq!(cob.branches_total, 2);
        assert_eq!(cob.branches_covered, 1);
    }

    #[test]
    fn validates_api_and_browser_assertions() {
        let spec = json!({
            "expectedStatus": 200,
            "maxLatencyMs": 500,
            "jsonAssertions": [
                { "path": "items[0].name", "equals": "alpha" }
            ]
        });
        assert!(
            validate_api_assertions(200, 42, &[], r#"{"items":[{"name":"alpha"}]}"#, &spec).is_ok()
        );
        assert!(
            validate_api_assertions(200, 42, &[], r#"{"items":[{"name":"beta"}]}"#, &spec).is_err()
        );

        let html = r#"<html lang="en"><head><title>Portal</title></head><body><button data-testid="save">Save</button><img src="/a.png" alt="logo"></body></html>"#;
        let step = json!({
            "assertTitleContains": "Portal",
            "assertSelector": "[data-testid=\"save\"]",
            "checkAccessibility": true
        });
        assert!(evaluate_browser_html(html, &step).is_ok());
        let bad_html =
            r#"<html><head><title>Portal</title></head><body><img src="/a.png"></body></html>"#;
        assert!(evaluate_browser_html(bad_html, &step).is_err());
    }
}
