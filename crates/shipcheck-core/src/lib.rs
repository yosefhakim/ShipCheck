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

fn is_detector_line(line: &str) -> bool {
    line.contains(".contains(\"") || line.contains(".find(\"")
        || line.starts_with("message:")
        || line.starts_with("auto_fix:")
}

fn has_prefixed_token(line: &str, prefix: &str, min_tail: usize) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        let tail_len = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count();
        if tail_len >= min_tail {
            return true;
        }
        rest = after;
    }
    false
}

fn has_secret_pattern(line: &str) -> bool {
    if is_detector_line(line) {
        return false;
    }
    let prefixes = ["AIza", "sk-proj-", "sk_live_", "ghp_", "AKIA"];
    if prefixes.iter().any(|p| has_prefixed_token(line, p, 12)) {
        return true;
    }
    if line.contains("-----BEGIN PRIVATE KEY-----")
        || line.contains("-----BEGIN RSA PRIVATE KEY-----")
        || line.contains("-----BEGIN EC PRIVATE KEY-----")
        || line.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
    {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    let has_key = lower.contains("api_key")
        || lower.contains("secret_key")
        || lower.contains("access_token")
        || lower.contains("db_password");
    let has_val = (line.contains("= \"") || line.contains(": \"") || line.contains("= '"))
        && !lower.contains("env")
        || false;
    let safe_placeholder = lower.contains("example") || lower.contains("placeholder");
    has_key && has_val && !safe_placeholder
}

fn has_real_eval_call(line: &str) -> bool {
    let mut offset = 0;
    while let Some(rel) = line[offset..].find("eval(") {
        let idx = offset + rel;
        let prev_ok = idx == 0
            || !line[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
        let after = line[idx + 5..].trim_start();
        let non_empty_arg = !after.is_empty() && !after.starts_with(')');
        if prev_ok && non_empty_arg {
            return true;
        }
        offset = idx + 5;
    }
    false
}

pub fn scan_content(file_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let is_rust = file_path.ends_with(".rs");
    let is_test_file =
        file_path.contains(".test.") || file_path.contains(".spec.") || file_path.contains("/tests/");
    let mut in_cfg_test = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.trim();

        if is_rust && line.contains("#[cfg(test)]") {
            in_cfg_test = true;
        }
        if line.starts_with("//") || line.starts_with('#') {
            continue;
        }

        if has_secret_pattern(line) && !is_test_file && !in_cfg_test {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "exposed_api_secret",
                severity: Severity::Critical,
                message: "Hardcoded API key, token, or private key found in source code".to_string(),
                auto_fix: "Move secret to .env and read via environment variable".to_string(),
            });
        }

        if !is_detector_line(line) && !is_test_file && !in_cfg_test
            && (line.contains("http://localhost") || line.contains("http://127.0.0.1"))
            && !is_test_file
            && !in_cfg_test
        {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "hardcoded_localhost",
                severity: Severity::High,
                message: "Hardcoded localhost URL will break after deploying to production".to_string(),
                auto_fix: "Replace with an environment-based URL (APP_URL) or relative path".to_string(),
            });
        }

        if !is_detector_line(line) && !is_test_file && !in_cfg_test
            && (line.contains("dangerouslySetInnerHTML")
                || has_real_eval_call(line)
                || line.contains(".innerHTML ="))
        {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "unsafe_xss_or_eval",
                severity: Severity::High,
                message: "Unsafe DOM injection or eval() detected".to_string(),
                auto_fix: "Sanitize HTML or replace eval() with safe JSON/AST parsing".to_string(),
            });
        }

        if !is_detector_line(line) && !is_test_file && !in_cfg_test
            && (line.contains("Access-Control-Allow-Origin: *") || line.contains("allow_any_origin"))
        {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "wildcard_cors",
                severity: Severity::High,
                message: "Wildcard CORS allows any external website to call your backend".to_string(),
                auto_fix: "Restrict CORS origins to your exact production domain".to_string(),
            });
        }

        let upper = line.to_ascii_uppercase();
        if !is_detector_line(line) && !is_test_file && !in_cfg_test
            && (upper.contains("SELECT ") || upper.contains("DELETE FROM ") || upper.contains("INSERT INTO "))
            && (line.contains("${") || line.contains("format!(\""))
        {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "sql_injection_risk",
                severity: Severity::Critical,
                message: "Dynamic string interpolation inside SQL query detected".to_string(),
                auto_fix: "Use parameterized queries or ORM query builder bindings".to_string(),
            });
        }

        if !is_detector_line(line) && !is_test_file && !in_cfg_test
            && (line.contains("APP_DEBUG=true") || line.contains("DEBUG = True"))
        {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "debug_mode_enabled",
                severity: Severity::High,
                message: "Debug mode is enabled and can leak stack traces and env secrets".to_string(),
                auto_fix: "Set APP_DEBUG=false in production configuration".to_string(),
            });
        }

        if is_rust && !is_test_file && !in_cfg_test && !is_detector_line(line) && line.contains(".unwrap()") {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "rust_unwrap_panic",
                severity: Severity::Medium,
                message: "Calling .unwrap() in production code can crash the server on bad input".to_string(),
                auto_fix: "Handle Option/Result gracefully using `?`, `unwrap_or_default()`, or `match`".to_string(),
            });
        }
    }

    findings
}

fn should_skip_dir(name: &str) -> bool {
    matches!(name, "target" | "node_modules" | ".git" | "build" | "dist")
}

fn is_scannable_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == ".env" || name == ".env.production" {
        return true;
    }
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "json" | "toml" | "yml" | "yaml")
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

    if root.join(".env").exists() {
        findings.push(Finding {
            file: ".env".to_string(),
            line: 1,
            rule: "committed_env_file",
            severity: Severity::Critical,
            message: ".env file exists in repository root — secrets may be exposed publicly".to_string(),
            auto_fix: "Add .env to .gitignore, remove it from git history, and provide .env.example instead".to_string(),
        });
    }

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
    fn detects_secrets_sql_and_localhost() {
        let sample = "const k = \"AIzaSyDummySecret12345\";\nconst q = `SELECT * FROM users WHERE id = ${id}`;\nfetch(\"http://localhost:3000\");";
        let res = scan_content("src/app.ts", sample);
        assert_eq!(res.len(), 3);
        assert_eq!(res[0].rule, "exposed_api_secret");
        assert_eq!(res[1].rule, "sql_injection_risk");
        assert_eq!(res[2].rule, "hardcoded_localhost");
    }

    #[test]
    fn ignores_unwrap_inside_rust_tests() {
        let sample = "pub fn ok() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n  #[test]\n  fn t() { Some(1).unwrap(); }\n}";
        let res = scan_content("src/lib.rs", sample);
        assert!(res.is_empty());
    }

    #[test]
    fn distinguishes_eval_docs_from_real_eval() {
        let docs = "const msg = 'Catches XSS/eval() sinks in code';";
        assert!(scan_content("src/i18n.ts", docs).is_empty());

        let exploit = "const out = eval(req.body.code);";
        let res = scan_content("src/api.ts", exploit);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].rule, "unsafe_xss_or_eval");
    }
}
