//! Reads test reports: the files of a tar archive (as `docker cp` makes them) and JUnit XML.

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use crate::store::NewTestResult;

/// At most this many test cases are read from one upload.
pub const MAX_CASES: usize = 20_000;
const MAX_MESSAGE: usize = 4000;

/// The regular files of a tar archive: (path, content). Handles ustar, GNU long names and pax
/// path records; anything else (links, devices) is skipped. Stops at the first broken header.
pub fn tar_files(data: &[u8]) -> Vec<(String, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0;
    let mut long_name: Option<String> = None;
    while pos + 512 <= data.len() {
        let h = &data[pos..pos + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let Some(size) = octal(&h[124..136]) else {
            break;
        };
        let start = pos + 512;
        let Some(end) = start.checked_add(size).filter(|e| *e <= data.len()) else {
            break;
        };
        let body = &data[start..end];
        let kind = h[156];
        let name = || {
            let n = cstr(&h[0..100]);
            let prefix = cstr(&h[345..500]);
            if &h[257..262] == b"ustar" && !prefix.is_empty() {
                format!("{prefix}/{n}")
            } else {
                n
            }
        };
        match kind {
            b'L' => long_name = Some(cstr(body)),
            b'x' => long_name = pax_path(body).or(long_name),
            b'0' | 0 => out.push((long_name.take().unwrap_or_else(name), body)),
            _ => long_name = None,
        }
        pos = start + size.div_ceil(512) * 512;
    }
    out
}

fn octal(field: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(field).ok()?;
    let s = s.trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Some(0);
    }
    usize::from_str_radix(s, 8).ok()
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// The `path` of a pax extended header: records of "<len> key=value\n".
fn pax_path(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    text.lines().find_map(|l| {
        let (_, rec) = l.split_once(' ')?;
        rec.strip_prefix("path=").map(str::to_string)
    })
}

/// Test cases in a JUnit XML document (`<testsuites>`, `<testsuite>` and `<testcase>` with
/// `<failure>`, `<error>` or `<skipped>`). `suite` defaults to the file name.
pub fn parse_junit(xml: &[u8], file: &str, out: &mut Vec<NewTestResult>) -> Result<(), String> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut suites: Vec<String> = Vec::new();
    let mut case: Option<NewTestResult> = None;
    // Inside <failure>/<error>/<skipped>, collecting its text when there is no message.
    let mut collecting = false;
    let mut buf = Vec::new();
    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(|e| format!("{file}: not valid XML: {e}"))?;
        match event {
            Event::Eof => break,
            Event::Start(e) => {
                handle_start(&e, file, &mut suites, &mut case, &mut collecting, out)?;
            }
            Event::Empty(e) => {
                handle_start(&e, file, &mut suites, &mut case, &mut collecting, out)?;
                collecting = false;
                match e.local_name().into_inner() {
                    "testcase" => {
                        if let Some(c) = case.take() {
                            out.push(c);
                        }
                    }
                    "testsuite" => {
                        suites.pop();
                    }
                    _ => {}
                }
            }
            Event::Text(t) if collecting => {
                if let Some(c) = case.as_mut()
                    && c.message.len() < MAX_MESSAGE
                {
                    let text = t.into_inner().into_owned();
                    let text = unescape(&text);
                    if !c.message.is_empty() {
                        c.message.push('\n');
                    }
                    c.message.push_str(&text);
                }
            }
            Event::CData(t) if collecting => {
                if let Some(c) = case.as_mut()
                    && c.message.len() < MAX_MESSAGE
                {
                    if !c.message.is_empty() {
                        c.message.push('\n');
                    }
                    c.message.push_str(&t.into_inner());
                }
            }
            Event::End(e) => match e.local_name().into_inner() {
                "testcase" => {
                    if let Some(mut c) = case.take() {
                        truncate(&mut c.message);
                        out.push(c);
                        if out.len() > MAX_CASES {
                            return Err(format!("more than {MAX_CASES} test cases"));
                        }
                    }
                }
                "testsuite" => {
                    suites.pop();
                }
                "failure" | "error" | "skipped" => collecting = false,
                _ => {}
            },
            _ => {}
        }
        buf.clear();
    }
    Ok(())
}

fn handle_start(
    e: &BytesStart,
    file: &str,
    suites: &mut Vec<String>,
    case: &mut Option<NewTestResult>,
    collecting: &mut bool,
    out: &mut Vec<NewTestResult>,
) -> Result<(), String> {
    let attr = |name: &str| -> Option<String> {
        e.attributes()
            .flatten()
            .find_map(|a| (a.key.local_name().into_inner() == name).then(|| unescape(&a.value)))
    };
    match e.local_name().into_inner() {
        "testsuite" => {
            suites.push(attr("name").unwrap_or_default());
        }
        "testcase" => {
            // An empty <testcase/> is complete at once; flush any previous one left open.
            if let Some(c) = case.take() {
                out.push(c);
            }
            let secs: f64 = attr("time")
                .and_then(|t| t.trim().parse().ok())
                .filter(|t: &f64| t.is_finite() && *t >= 0.0)
                .unwrap_or(0.0);
            let suite = suites
                .iter()
                .rev()
                .find(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| file.to_string());
            *case = Some(NewTestResult {
                classname: limit(attr("classname").unwrap_or_else(|| suite.clone())),
                suite: limit(suite),
                name: limit(attr("name").unwrap_or_else(|| "(unnamed)".into())),
                status: "passed",
                duration_ms: (secs * 1000.0).round().min(1e12) as i64,
                message: String::new(),
            });
        }
        tag @ ("failure" | "error" | "skipped") => {
            if let Some(c) = case.as_mut() {
                c.status = match tag {
                    "failure" => "failed",
                    "error" => "error",
                    _ if c.status == "passed" => "skipped",
                    _ => c.status,
                };
                if let Some(m) = attr("message").filter(|m| !m.is_empty()) {
                    c.message = m;
                }
                *collecting = c.message.is_empty();
            }
        }
        _ => {}
    }
    Ok(())
}

fn limit(mut s: String) -> String {
    if s.len() > 500 {
        let mut cut = 500;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

fn truncate(s: &mut String) {
    if s.len() > MAX_MESSAGE {
        let mut cut = MAX_MESSAGE;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
}

/// XML's predefined entities and numeric character references.
fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let ch = match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Reads every `.xml` file in a tar archive as JUnit.
pub fn results_from_tar(data: &[u8]) -> Result<Vec<NewTestResult>, String> {
    let mut out = Vec::new();
    for (path, body) in tar_files(data) {
        if path.ends_with(".xml") {
            parse_junit(body, &path, &mut out)?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = r#"<?xml version="1.0"?>
<testsuites>
  <testsuite name="math" tests="4">
    <testcase classname="math.Add" name="adds" time="0.25"/>
    <testcase classname="math.Add" name="overflows" time="1">
      <failure message="expected 3 &amp; got 4">trace</failure>
    </testcase>
    <testcase classname="math.Div" name="by zero"><error><![CDATA[panic at <div>]]></error></testcase>
    <testcase classname="math.Div" name="later"><skipped/></testcase>
  </testsuite>
  <testsuite name="io"><testcase name="reads"></testcase></testsuite>
</testsuites>"#;

    #[test]
    fn parses_junit() {
        let mut out = Vec::new();
        parse_junit(REPORT.as_bytes(), "r.xml", &mut out).unwrap();
        let got: Vec<(&str, &str, &str, i64, &str)> = out
            .iter()
            .map(|t| {
                (
                    t.classname.as_str(),
                    t.name.as_str(),
                    t.status,
                    t.duration_ms,
                    t.message.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("math.Add", "adds", "passed", 250, ""),
                (
                    "math.Add",
                    "overflows",
                    "failed",
                    1000,
                    "expected 3 & got 4"
                ),
                ("math.Div", "by zero", "error", 0, "panic at <div>"),
                ("math.Div", "later", "skipped", 0, ""),
                ("io", "reads", "passed", 0, ""),
            ]
        );
        assert_eq!(out[0].suite, "math");
        assert!(parse_junit(b"<testsuite><testcase", "x", &mut vec![]).is_err());
    }

    fn header(name: &str, size: usize, kind: u8) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        let s = format!("{size:011o}");
        h[124..135].copy_from_slice(s.as_bytes());
        h[156] = kind;
        h[257..262].copy_from_slice(b"ustar");
        h
    }

    fn entry(tar: &mut Vec<u8>, name: &str, body: &[u8], kind: u8) {
        tar.extend(header(name, body.len(), kind));
        tar.extend(body);
        tar.resize(tar.len().div_ceil(512) * 512, 0);
    }

    #[test]
    fn reads_tar() {
        let mut tar = Vec::new();
        entry(&mut tar, "reports/", b"", b'5');
        entry(&mut tar, "reports/a.xml", REPORT.as_bytes(), b'0');
        let long = format!("reports/{}.xml", "x".repeat(120));
        entry(
            &mut tar,
            "././@LongLink",
            format!("{long}\0").as_bytes(),
            b'L',
        );
        entry(
            &mut tar,
            "short",
            b"<testsuite name=\"s\"><testcase name=\"t\"/></testsuite>",
            b'0',
        );
        entry(&mut tar, "pax", b"30 path=reports/from-pax.txt\n", b'x');
        entry(&mut tar, "ignored.xml", b"not xml at all <<<", b'0');
        tar.extend([0u8; 1024]);
        let files = tar_files(&tar);
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["reports/a.xml", long.as_str(), "reports/from-pax.txt"]
        );
        let results = results_from_tar(&tar).unwrap();
        assert_eq!(results.len(), 6);
        assert_eq!(results[5].suite, "s");
        assert!(tar_files(&tar[..700]).len() <= 1, "truncated input stops");
    }
}
