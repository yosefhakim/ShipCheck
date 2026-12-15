use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub rule: &'static str,
    pub severity: Severity,
    pub message: String,
    pub auto_fix: String,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub score: u8,
    pub findings: Vec<Finding>,
}

pub fn scan_content(file_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let is_rust = file_path.ends_with(".rs");

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.trim();
        if line.starts_with("//") || line.starts_with('#') {
            continue;
        }

        if line.contains("AIza") || line.contains("sk-proj-") || line.contains("ghp_") || line.contains("AKIA") {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "exposed_api_secret",
                severity: Severity::Critical,
                message: "Possible hardcoded API key or secret token found in source code".to_string(),
                auto_fix: "Move secret to .env and read via environment variable (std::env::var / process.env)".to_string(),
            });
        }

        if line.contains("http://localhost") || line.contains("http://127.0.0.1") {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "hardcoded_localhost",
                severity: Severity::High,
                message: "Hardcoded localhost URL will break after deploying to production".to_string(),
                auto_fix: "Replace with an environment-based URL (e.g. APP_URL or relative path /api/...)".to_string(),
            });
        }

        if line.contains("dangerouslySetInnerHTML") || line.contains("eval(") {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "unsafe_xss_or_eval",
                severity: Severity::High,
                message: "Unsafe DOM injection or eval() detected".to_string(),
                auto_fix: "Sanitize HTML or replace eval() with safe JSON/AST parsing".to_string(),
            });
        }

        if is_rust && line.contains(".unwrap()") && !file_path.contains("test") {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "rust_unwrap_panic",
                severity: Severity::Medium,
                message: "Calling .unwrap() in production code can crash the server on bad input".to_string(),
                auto_fix: "Handle the Option/Result gracefully using `?`, `unwrap_or_default()`, or `match`".to_string(),
            });
        }
    }

    findings
}

fn should_skip_dir(name: &str) -> bool {
    matches!(name, "target" | "node_modules" | ".git" | "build" | "dist")
}

fn is_scannable_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "json")
    )
}

fn walk_dir(dir: &Path, files_scanned: &mut usize, findings: &mut Vec<Finding>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if !should_skip_dir(name) {
                    walk_dir(&path, files_scanned, findings)?;
                }
            }
        } else if is_scannable_file(&path) {
            if let Ok(content) = fs::read_to_string(&path) {
                *files_scanned += 1;
                let display = path.to_string_lossy().to_string();
                findings.extend(scan_content(&display, &content));
            }
        }
    }
    Ok(())
}

pub fn scan_directory(root: &Path) -> std::io::Result<ScanReport> {
    let mut files_scanned = 0;
    let mut findings = Vec::new();
    walk_dir(root, &mut files_scanned, &mut findings)?;

    let mut penalty: i32 = 0;
    for f in &findings {
        penalty += match f.severity {
            Severity::Critical => 20,
            Severity::High => 10,
            Severity::Medium => 3,
        };
    }
    let score = (100 - penalty).max(0) as u8;

    Ok(ScanReport {
        files_scanned,
        score,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_exposed_key_and_localhost() {
        let sample = "const key = \"AIzaSyDummySecret1234567890\";\nfetch(\"http://localhost:3000/api\");";
        let res = scan_content("src/app.ts", sample);
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].rule, "exposed_api_secret");
        assert_eq!(res[1].rule, "hardcoded_localhost");
    }
}
