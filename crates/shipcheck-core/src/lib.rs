use std::collections::HashSet;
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

fn is_comment_line(line: &str) -> bool {
    line.starts_with("//")
        || line.starts_with('#')
        || line.starts_with("/*")
        || line.starts_with("* ")
        || line.starts_with("<!--")
}

fn is_detector_line(line: &str) -> bool {
    line.contains(".contains(\"")
        || line.contains(".find(\"")
        || line.contains(".split_once(\"")
        || line.starts_with("message:")
        || line.starts_with("auto_fix:")
        || line.starts_with("rule:")
}

fn normalize_path(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn is_test_or_eval_file(path: &str) -> bool {
    let p = normalize_path(path);
    p.contains(".test.")
        || p.contains(".spec.")
        || p.contains("_test.")
        || p.contains("_spec.")
        || p.contains("/tests/")
        || p.contains("/test/")
        || p.contains("/__tests__/")
        || p.contains("/__mocks__/")
        || p.contains("/mocks/")
        || p.contains("/fixtures/")
        || p.contains("/evals/")
        || p.contains("/eval/")
        || p.contains("/examples/")
        || p.contains("/example/")
        || p.contains("/demos/")
        || p.contains("/demo/")
        || p.contains("/stories/")
        || p.contains("playwright.config.")
        || p.contains("cypress.config.")
        || p.contains("jest.config.")
        || p.contains("vitest.config.")
        || p.contains("playwright-visual-regression")
        || p.ends_with("evals.json")
}

fn is_local_tooling_file(path: &str) -> bool {
    let p = normalize_path(path);
    p.ends_with(".mcp.json")
        || p.ends_with("/mcp.json")
        || p.contains("docker-compose")
        || p.contains("devcontainer")
        || p.contains("/scripts/")
        || p.contains("/preflight/")
        || p.ends_with("preflight.py")
        || p.contains("health_check")
        || p.contains("healthcheck")
        || p.contains("router_health")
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

fn extract_assigned_value(line: &str) -> Option<&str> {
    for sep in ["= \"", ": \"", "= '", ": '"] {
        if let Some((_, rest)) = line.split_once(sep) {
            let quote = sep.chars().last()?;
            let end = rest.find(quote)?;
            return Some(&rest[..end]);
        }
    }
    None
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
    if !has_key || lower.contains("env") {
        return false;
    }
    let Some(val) = extract_assigned_value(line) else {
        return false;
    };
    let val_trim = val.trim();
    if val_trim.len() < 8 {
        return false;
    }
    let vl = val_trim.to_ascii_lowercase();
    let placeholders = [
        "example",
        "placeholder",
        "your_",
        "your-",
        "dummy",
        "fake",
        "mock",
        "test",
        "sample",
        "redacted",
        "changeme",
        "replace",
        "todo",
        "none",
        "null",
        "true",
        "false",
        "xxx",
        "***",
        "...",
    ];
    if vl.starts_with('<') && vl.ends_with('>') {
        return false;
    }
    !placeholders.iter().any(|p| vl.contains(p))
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

fn is_sanitized_inner_html(line: &str) -> bool {
    let Some((_, rhs_raw)) = line.split_once(".innerHTML =") else {
        return false;
    };
    let rhs = rhs_raw.trim().trim_end_matches(';').trim();
    if rhs.contains("DOMPurify.sanitize(")
        || rhs.contains("sanitizeHtml(")
        || rhs.contains("escapeHtml(")
    {
        return true;
    }
    if rhs.starts_with("esc(") && !rhs.contains("${") {
        return true;
    }
    false
}

fn is_static_inner_html(line: &str) -> bool {
    let Some((_, rhs_raw)) = line.split_once(".innerHTML =") else {
        return false;
    };
    let rhs = rhs_raw.trim().trim_end_matches(';').trim();
    if rhs.is_empty() || rhs == "\"\"" || rhs == "''" || rhs == "``" {
        return true;
    }
    if rhs.contains("${") || rhs.contains('+') {
        return false;
    }
    (rhs.starts_with('"') && rhs.ends_with('"'))
        || (rhs.starts_with('\'') && rhs.ends_with('\''))
        || (rhs.starts_with('`') && rhs.ends_with('`'))
}

fn is_sql_injection_line(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    let has_interp = line.contains("${")
        || line.contains("format!(\"")
        || line.contains("f\"")
        || line.contains("f'");
    if !has_interp {
        return false;
    }
    if upper.contains("<SELECT") || upper.contains("</SELECT") {
        return false;
    }
    let is_select = match upper.find("SELECT ") {
        Some(pos) => upper[pos + 7..].contains(" FROM "),
        None => false,
    };
    let is_update = match upper.find("UPDATE ") {
        Some(pos) => upper[pos + 7..].contains(" SET "),
        None => false,
    };
    is_select
        || is_update
        || upper.contains("DELETE FROM ")
        || upper.contains("INSERT INTO ")
}

pub fn score_findings_for_repo(files_scanned: usize, findings: &[Finding]) -> u8 {
    let mut seen = HashSet::new();
    let mut penalty: f64 = 0.0;
    for f in findings {
        if seen.insert((f.file.as_str(), f.rule)) {
            penalty += match f.severity {
                Severity::Critical => 20.0,
                Severity::High => 10.0,
                Severity::Medium => 3.0,
            };
        }
    }
    if penalty <= 0.0 {
        return 100;
    }
    if files_scanned <= 100 {
        return (100.0 - penalty).max(0.0).round() as u8;
    }
    let scale = (files_scanned as f64 / 100.0).log2().max(1.0);
    (100.0 - penalty / scale).clamp(5.0, 99.0).round() as u8
}

pub fn score_findings(findings: &[Finding]) -> u8 {
    score_findings_for_repo(1, findings)
}

pub fn scan_content(file_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let is_rust = file_path.ends_with(".rs");
    let is_test_file = is_test_or_eval_file(file_path);
    let is_tooling = is_local_tooling_file(file_path);
    let mut in_cfg_test = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.trim();

        if is_rust && line.contains("#[cfg(test)]") {
            in_cfg_test = true;
        }
        if is_comment_line(line) || is_test_file || in_cfg_test {
            continue;
        }

        if has_secret_pattern(line) {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "exposed_api_secret",
                severity: Severity::Critical,
                message: "Hardcoded API key, token, or private key found in source code".to_string(),
                auto_fix: "Move secret to .env and read via environment variable".to_string(),
            });
        }

        if !is_detector_line(line)
            && !is_tooling
            && (line.contains("http://localhost") || line.contains("http://127.0.0.1"))
        {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "hardcoded_localhost",
                severity: Severity::Medium,
                message: "Hardcoded localhost URL may break after deploying to production".to_string(),
                auto_fix: "Replace with an environment-based URL (APP_URL) or relative path".to_string(),
            });
        }

        if !is_detector_line(line)
            && (line.contains("dangerouslySetInnerHTML")
                || has_real_eval_call(line)
                || (line.contains(".innerHTML =") && !is_static_inner_html(line) && !is_sanitized_inner_html(line)))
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

        if !is_detector_line(line)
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

        if !is_detector_line(line) && is_sql_injection_line(line) {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_num,
                rule: "sql_injection_risk",
                severity: Severity::Critical,
                message: "Dynamic string interpolation inside SQL query detected".to_string(),
                auto_fix: "Use parameterized queries or ORM query builder bindings".to_string(),
            });
        }

        if !is_detector_line(line)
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

        if is_rust && !is_detector_line(line) && line.contains(".unwrap()") {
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
    matches!(
        name,
        "target"
            | "node_modules"
            | ".git"
            | "build"
            | "dist"
            | ".next"
            | "vendor"
            | "__pycache__"
            | ".venv"
            | "venv"
            | "coverage"
    )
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

    let score = score_findings_for_repo(files_scanned, &findings);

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

    #[test]
    fn avoids_sql_false_positive_on_html_select() {
        let html = "const s = `<select id=\"${id}\">Select ${label}</select>`;";
        assert!(scan_content("src/ui.js", html).is_empty());
    }

    #[test]
    fn ignores_evals_playwright_and_mcp_configs() {
        assert!(scan_content("plugins/a/evals/evals.json", "\"api_key\": \"realLooking123456\"").is_empty());
        assert!(scan_content("apps/playwright.config.ts", "baseURL: \"http://localhost:3000\"").is_empty());
        assert!(scan_content("plugins/github/.mcp.json", "\"url\": \"http://localhost:8080\"").is_empty());
    }

    #[test]
    fn ignores_static_inner_html_and_caps_per_file_penalty() {
        assert!(scan_content("src/a.js", "el.innerHTML = \"\";").is_empty());
        assert!(scan_content("src/a.js", "el.innerHTML = \"<span>OK</span>\";").is_empty());

        let dyn_html = "a.innerHTML = `<b>${x}</b>`;\nb.innerHTML = `<i>${y}</i>`;";
        let res = scan_content("src/a.js", dyn_html);
        assert_eq!(res.len(), 2);
        assert_eq!(score_findings(&res), 90);
    }
}
