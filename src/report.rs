//! Report rendering: human-readable text, JSON and SARIF 2.1.0.

use crate::finding::{Finding, Severity};
use crate::{Score, rules};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Results for one input file.
#[derive(Debug, Clone, Serialize)]
pub struct FileReport {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<Score>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Count findings per severity.
pub fn counts(files: &[FileReport]) -> [usize; 5] {
    let mut c = [0usize; 5];
    for f in files.iter().flat_map(|f| &f.findings) {
        c[f.severity as usize] += 1;
    }
    c
}

const ORDER: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

fn paint(s: &str, sev: Severity, color: bool) -> String {
    if !color {
        return s.to_string();
    }
    let code = match sev {
        Severity::Critical => "1;35",
        Severity::High => "1;31",
        Severity::Medium => "33",
        Severity::Low => "36",
        Severity::Info => "2",
    };
    format!("\x1b[{code}m{s}\x1b[0m")
}

/// Render the human-readable report.
pub fn human(files: &[FileReport], color: bool, show_details: bool) -> String {
    let mut out = String::new();
    for f in files {
        let kind = f.kind.as_deref().unwrap_or("?");
        let _ = writeln!(out, "== {} [{kind}]", f.path);
        if let Some(e) = &f.error {
            let _ = writeln!(out, "  error: {e}");
            out.push('\n');
            continue;
        }
        if show_details && !f.details.is_empty() {
            for d in &f.details {
                let _ = writeln!(out, "  | {d}");
            }
        }
        if f.findings.is_empty() {
            let _ = writeln!(out, "  no findings");
        }
        let mut sorted: Vec<&Finding> = f.findings.iter().collect();
        sorted.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.rule_id.cmp(&b.rule_id)));
        for x in sorted {
            let tag = format!("{:<8}", x.severity.as_str().to_uppercase());
            let _ = writeln!(
                out,
                "  {} {} {} @ {}",
                paint(&tag, x.severity, color),
                x.rule_id,
                x.title,
                x.location
            );
            let _ = writeln!(out, "           {}", x.message);
            if let Some(e) = &x.evidence {
                let _ = writeln!(out, "           evidence: {e}");
            }
        }
        out.push('\n');
    }
    let c = counts(files);
    let errors = files.iter().filter(|f| f.error.is_some()).count();
    let _ = write!(
        out,
        "Summary: {} file(s), {} finding(s):",
        files.len(),
        c.iter().sum::<usize>()
    );
    for s in ORDER {
        let _ = write!(out, " {} {}", c[s as usize], s.as_str());
    }
    if errors > 0 {
        let _ = write!(out, ", {errors} error(s)");
    }
    out.push('\n');
    out
}

/// Render the JSON report.
pub fn json(files: &[FileReport]) -> Value {
    let c = counts(files);
    let mut summary = serde_json::Map::new();
    for s in ORDER {
        summary.insert(s.as_str().to_string(), json!(c[s as usize]));
    }
    summary.insert("total".into(), json!(c.iter().sum::<usize>()));
    summary.insert(
        "errors".into(),
        json!(files.iter().filter(|f| f.error.is_some()).count()),
    );
    json!({
        "tool": "bootlint",
        "version": env!("CARGO_PKG_VERSION"),
        "files": files,
        "summary": summary,
    })
}

fn uri(path: &str) -> String {
    let p = path.replace('\\', "/");
    p.chars()
        .map(|c| match c {
            ' ' => "%20".to_string(),
            '#' => "%23".to_string(),
            '%' => "%25".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// Render a SARIF 2.1.0 log.
pub fn sarif(files: &[FileReport]) -> Value {
    let used: BTreeSet<&str> = files
        .iter()
        .flat_map(|f| f.findings.iter().map(|x| x.rule_id.as_str()))
        .collect();
    let all = rules::all();
    let rule_list: Vec<_> = all.iter().filter(|r| used.contains(r.id)).collect();
    let rule_index = |id: &str| rule_list.iter().position(|r| r.id == id);
    let rules_json: Vec<Value> = rule_list
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.title,
                "shortDescription": { "text": r.title },
                "fullDescription": { "text": r.help },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": { "severity": r.severity.as_str(), "tags": ["security", "boot-chain"] },
            })
        })
        .collect();
    let mut results = Vec::new();
    for f in files {
        for x in &f.findings {
            let mut text = format!("{} ({})", x.message, x.location);
            if let Some(e) = &x.evidence {
                let _ = write!(text, " Evidence: {e}");
            }
            let mut r = json!({
                "ruleId": x.rule_id,
                "level": x.severity.sarif_level(),
                "message": { "text": text },
                "locations": [{
                    "physicalLocation": { "artifactLocation": { "uri": uri(&f.path) } },
                    "logicalLocations": [{ "name": x.location, "kind": "member" }],
                }],
                "properties": { "severity": x.severity.as_str() },
            });
            if let Some(i) = rule_index(&x.rule_id) {
                r["ruleIndex"] = json!(i);
            }
            results.push(r);
        }
    }
    let notifications: Vec<Value> = files
        .iter()
        .filter_map(|f| {
            f.error.as_ref().map(|e| {
                json!({
                    "level": "error",
                    "message": { "text": format!("{}: {e}", f.path) },
                })
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "bootlint",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules_json,
            }},
            "invocations": [{
                "executionSuccessful": notifications.is_empty(),
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<FileReport> {
        vec![
            FileReport {
                path: "dir/u boot.env".into(),
                kind: Some("uboot-env".into()),
                findings: vec![
                    Finding::new("BL-ENV-001", "bootdelay", "msg").evidence("bootdelay=3"),
                    Finding::new("BL-CMD-002", "bootargs", "shell"),
                ],
                details: vec!["note".into()],
                score: None,
                error: None,
            },
            FileReport {
                path: "bad.bin".into(),
                kind: None,
                findings: vec![],
                details: vec![],
                score: None,
                error: Some("unrecognized".into()),
            },
        ]
    }

    #[test]
    fn human_report_sorts_by_severity_and_summarizes() {
        let s = human(&sample(), false, true);
        let crit = s.find("BL-CMD-002").unwrap();
        let high = s.find("BL-ENV-001").unwrap();
        assert!(crit < high, "critical first:\n{s}");
        assert!(s.contains("evidence: bootdelay=3"));
        assert!(s.contains("1 critical 1 high"));
        assert!(s.contains("1 error(s)"));
        assert!(!s.contains("\x1b["));
    }

    #[test]
    fn json_report_shape() {
        let v = json(&sample());
        assert_eq!(v["summary"]["total"], 2);
        assert_eq!(v["summary"]["critical"], 1);
        assert_eq!(v["files"][0]["findings"][0]["rule_id"], "BL-ENV-001");
        assert_eq!(v["files"][0]["findings"][0]["severity"], "high");
    }

    #[test]
    fn sarif_report_shape() {
        let v = sarif(&sample());
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        let r0 = &run["results"][0];
        assert_eq!(r0["level"], "error");
        assert_eq!(
            r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "dir/u%20boot.env"
        );
        let idx = r0["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(run["tool"]["driver"]["rules"][idx]["id"], "BL-ENV-001");
        assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    }
}
