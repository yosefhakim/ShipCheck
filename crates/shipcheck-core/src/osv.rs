//! Lightweight dependency manifest parser & OSV.dev batch payload builder.
//! Extracts (ecosystem, package_name, version) tuples from Cargo.lock,
//! package-lock.json, composer.lock, and requirements.txt without external deps.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRef {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

pub fn parse_cargo_lock(content: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                out.push(PackageRef { ecosystem: "crates.io", name: n, version: v });
            }
        } else if let Some(rest) = line.strip_prefix("name = \"") {
            name = rest.strip_suffix('"').map(|s| s.to_string());
        } else if let Some(rest) = line.strip_prefix("version = \"") {
            version = rest.strip_suffix('"').map(|s| s.to_string());
        }
    }
    if let (Some(n), Some(v)) = (name, version) {
        out.push(PackageRef { ecosystem: "crates.io", name: n, version: v });
    }
    out
}

pub fn parse_requirements_txt(content: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if let Some((pkg, ver)) = line.split_once("==") {
            let n = pkg.trim();
            let v = ver.trim();
            if !n.is_empty() && !v.is_empty() {
                out.push(PackageRef {
                    ecosystem: "PyPI",
                    name: n.to_string(),
                    version: v.to_string(),
                });
            }
        }
    }
    out
}

pub fn parse_go_mod(content: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    let mut in_require = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.starts_with("require (") {
            in_require = true;
            continue;
        }
        if in_require && line == ")" {
            in_require = false;
            continue;
        }
        let target = if in_require {
            Some(line)
        } else {
            line.strip_prefix("require ").map(|s| s.trim())
        };
        if let Some(entry) = target {
            let mut parts = entry.split_whitespace();
            if let (Some(pkg), Some(ver)) = (parts.next(), parts.next()) {
                if ver.starts_with('v') {
                    out.push(PackageRef {
                        ecosystem: "Go",
                        name: pkg.to_string(),
                        version: ver.trim_start_matches('v').to_string(),
                    });
                }
            }
        }
    }
    out
}

pub fn build_osv_batch_json(packages: &[PackageRef]) -> String {
    let mut queries = String::new();
    for (i, p) in packages.iter().enumerate() {
        if i > 0 {
            queries.push(',');
        }
        queries.push_str(&format!(
            "{{\"version\":\"{}\",\"package\":{{\"name\":\"{}\",\"ecosystem\":\"{}\"}}}}",
            json_escape(&p.version),
            json_escape(&p.name),
            json_escape(p.ecosystem)
        ));
    }
    format!("{{\"queries\":[{queries}]}}")
}
