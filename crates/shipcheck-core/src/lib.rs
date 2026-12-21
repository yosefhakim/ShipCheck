//! ShipCheck Core v1.0.0 — Fast, context-aware pre-deployment security scanner.
//! Uses Shannon entropy, public-key allowlists, multi-language rules (Rust, PHP/Laravel,
//! JS/TS, Python, Go, Java, Ruby, C#, Shell, Dockerfile, SQL), inline suppressions,
//! and test/docs/bench path exclusion to minimize false positives while catching real bugs.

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
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub score: u8,
    pub findings: Vec<Finding>,
}

/// Computes Shannon entropy (bits per character) for secret likelihood scoring.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn redact_snippet(line: &str) -> String {
    let trimmed = line.trim();
    let mut out = if trimmed.len() > 140 {
        format!("{}...", &trimmed[..137])
    } else {
        trimmed.to_string()
    };
    // Mask long values after quotes in assignment-like lines
    if let Some(val) = extract_assigned_value(&out) {
        if val.len() >= 18 && shannon_entropy(val) >= 3.2 && !is_placeholder_or_public(val, &out) {
            let prefix = &val[..4.min(val.len())];
            let masked = format!("{}<REDACTED>", prefix);
            out = out.replace(val, &masked);
        }
    }
    out
}

fn has_inline_ignore(line: &str, prev_line: Option<&str>) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("shipcheck:ignore") || lower.contains("shipcheck-ignore") {
        return true;
    }
    if let Some(prev) = prev_line {
        let p = prev.to_ascii_lowercase();
        if p.contains("shipcheck:ignore") || p.contains("shipcheck-ignore") {
            return true;
        }
    }
    false
}

fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//")
        || t.starts_with('#')
        || t.starts_with("/*")
        || t.starts_with("* ")
        || t.starts_with("<!--")
        || t.starts_with("{{--")
}

fn is_detector_line(line: &str) -> bool {
    let t = line.trim_start();
    line.contains(".contains(\"")
        || line.contains(".find(\"")
        || line.contains(".split_once(\"")
        || t.starts_with("message:")
        || t.starts_with("auto_fix:")
        || t.starts_with("rule:")
}

fn normalize_path(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn is_test_or_docs_file(path: &str) -> bool {
    let p = format!("/{}", normalize_path(path).trim_start_matches('/'));
    p.contains(".test.")
        || p.contains(".spec.")
        || p.contains("_test.")
        || p.contains("_spec.")
        || p.contains("/tests/")
        || p.contains("/test/")
        || p.contains("/__tests__/")
        || p.contains("/__mocks__/")
        || p.contains("/mocks/")
        || p.contains("/mock/")
        || p.contains("/fixtures/")
        || p.contains("/fixture/")
        || p.contains("/evals/")
        || p.contains("/eval/")
        || p.contains("/examples/")
        || p.contains("/example/")
        || p.contains("/demos/")
        || p.contains("/demo/")
        || p.contains("/stories/")
        || p.contains("/benches/")
        || p.contains("/bench/")
        || p.contains("/docs/")
        || p.contains("/doc/")
        || p.ends_with("/build.rs")
        || p == "build.rs"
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
        || p.ends_with("preflight.py")
        || p.contains("docker-compose")
        || p.contains("devcontainer")
        || p.contains("/scripts/")
        || p.contains("/preflight/")
        || p.contains("health_check")
        || p.contains("healthcheck")
        || p.contains("router_health")
}

fn is_validation_or_comparison_line(line: &str) -> bool {
    line.contains(".starts_with(")
        || line.contains(".ends_with(")
        || line.contains(".contains(")
        || line.contains(".startsWith(")
        || line.contains(".includes(")
        || line.contains("assert!")
        || line.contains("assert_eq!")
        || line.contains(" == ")
        || line.contains(" != ")
        || line.contains(" === ")
        || line.contains(" !== ")
}

fn is_error_code_literal(val: &str) -> bool {
    if val.len() < 6 {
        return false;
    }
    let upper_snake = val
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    upper_snake
        && (val.ends_with("_MISSING")
            || val.ends_with("_INVALID")
            || val.ends_with("_ERROR")
            || val.ends_with("_REQUIRED")
            || val.ends_with("_EMPTY")
            || val.ends_with("_NOT_FOUND")
            || val.ends_with("_FAILED")
            || val.ends_with("_EXPIRED"))
}

fn is_public_key_context(line: &str, val: &str) -> bool {
    let l = line.to_ascii_lowercase();
    let v = val.to_ascii_lowercase();
    l.contains("algolia")
        || l.contains("next_public_")
        || l.contains("vite_")
        || l.contains("public_key")
        || l.contains("publishable")
        || l.contains("recaptcha")
        || l.contains("site_key")
        || l.contains("sitekey")
        || v.starts_with("pk_test_")
        || v.starts_with("pk_live_")
        || v.starts_with("egy_pk_")
}

fn is_placeholder_or_public(val: &str, line: &str) -> bool {
    if val.starts_with('<') && val.ends_with('>') {
        return true;
    }
    if is_error_code_literal(val) || is_public_key_context(line, val) {
        return true;
    }
    let lower = val.to_ascii_lowercase();
    let markers = [
        "example", "placeholder", "your_", "your-", "dummy", "fake", "mock", "test", "sample",
        "redacted", "changeme", "replace", "todo", "none", "null", "true", "false", "xxx", "***",
        "...", "secret_here", "api_key_here",
    ];
    markers.iter().any(|m| lower.contains(m))
}

fn has_prefixed_token(line: &str, prefix: &str, min_tail: usize) -> bool {
    let mut rest = line;
    while let Some(idx) = rest.find(prefix) {
        let after = &rest[idx + prefix.len()..];
        let tail_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if tail_len >= min_tail {
            return true;
        }
        rest = after;
    }
    false
}

fn extract_assigned_value(line: &str) -> Option<&str> {
    for sep in ["= \"", ": \"", "= '", ": '", "=\"", ":'", "='", ":\""] {
        if let Some((_, right)) = line.split_once(sep) {
            let quote = sep.chars().last().unwrap_or('"');
            if let Some(end) = right.find(quote) {
                return Some(&right[..end]);
            }
        }
    }
    None
}

fn has_secret_pattern(line: &str) -> bool {
    if is_public_key_context(line, "") {
        return false;
    }
    // 1) Known high-confidence secret prefixes
    let prefixes = [
        ("AIza", 16usize),
        ("sk-proj-", 16),
        ("sk_live_", 14),
        ("ghp_", 20),
        ("github_pat_", 20),
        ("AKIA", 16),
        ("xoxb-", 16),
        ("xoxp-", 16),
        ("egy_sk_live_", 16),
        ("sk_test_", 20),
    ];
    for (p, min_tail) in prefixes {
        if has_prefixed_token(line, p, min_tail) {
            return true;
        }
    }
    // 2) Private key headers
    if line.contains("-----BEGIN PRIVATE KEY-----")
        || line.contains("-----BEGIN RSA PRIVATE KEY-----")
        || line.contains("-----BEGIN EC PRIVATE KEY-----")
        || line.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
    {
        return true;
    }
    // 3) Assigned secret keyword with real entropy
    let lower = line.to_ascii_lowercase();
    let has_keyword = lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("secret_key")
        || lower.contains("client_secret")
        || lower.contains("access_token")
        || lower.contains("auth_token")
        || lower.contains("db_password")
        || lower.contains("jwt_secret");

    if has_keyword
        && !lower.contains("env::")
        && !lower.contains("std::env")
        && !lower.contains("process.env")
        && !lower.contains("getenv(")
        && !lower.contains("env(")
        && !lower.contains("os.environ")
        && !lower.contains("os.getenv")
    {
        if let Some(val) = extract_assigned_value(line) {
            if val.len() >= 10
                && !is_placeholder_or_public(val, line)
                && shannon_entropy(val) >= 3.0
            {
                return true;
            }
        }
    }
    false
}

fn has_real_eval_call(line: &str) -> bool {
    let mut rest = line;
    while let Some(idx) = rest.find("eval(") {
        let prev = rest[..idx].chars().next_back();
        let valid_boundary = prev
            .map(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
            .unwrap_or(true);
        if valid_boundary {
            let after = &rest[idx + 5..];
            if !after.trim_start().starts_with(')') {
                return true;
            }
        }
        rest = &rest[idx + 5..];
    }
    false
}

fn is_sanitized_inner_html(line: &str) -> bool {
    if let Some((_, right)) = line.split_once(".innerHTML") {
        let r = right.trim_start().trim_start_matches('=').trim_start();
        return r.contains("DOMPurify.sanitize(")
            || r.contains("sanitizeHtml(")
            || r.contains("escapeHtml(")
            || (r.starts_with("esc(") && !r.contains("${"));
    }
    false
}

fn is_static_inner_html(line: &str) -> bool {
    if let Some((_, right)) = line.split_once(".innerHTML") {
        let r = right.trim_start().trim_start_matches('=').trim_start().trim_end_matches(';').trim();
        if r.is_empty() || r == "\"\"" || r == "''" || r == "``" {
            return true;
        }
        if ((r.starts_with('"') && r.ends_with('"'))
            || (r.starts_with('\'') && r.ends_with('\''))
            || (r.starts_with('`') && r.ends_with('`')))
            && !r.contains("${")
            && !r.contains('+')
        {
            return true;
        }
    }
    false
}

fn is_sql_injection_line(line: &str, ext: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    if upper.contains("<SELECT") || upper.contains("</SELECT") {
        return false;
    }
    let has_sql = (upper.contains("SELECT ") && upper.contains(" FROM "))
        || (upper.contains("UPDATE ") && upper.contains(" SET "))
        || upper.contains("DELETE FROM ")
        || upper.contains("INSERT INTO ");
    if !has_sql {
        return false;
    }
    let has_interp = line.contains("${")
        || line.contains("format!(\"")
        || line.contains("f\"")
        || line.contains("f'")
        || (ext == "php" && (line.contains("DB::raw(") || line.contains("query(")) && line.contains('$'))
        || (ext == "go" && line.contains("fmt.Sprintf("))
        || ((ext == "js" || ext == "ts" || ext == "jsx" || ext == "tsx") && line.contains(" + ") && line.contains("req."))
        || (ext == "py" && (line.contains(".format(") || line.contains(" % ")));
    has_interp
}

fn is_command_injection_line(line: &str, ext: &str) -> bool {
    match ext {
        "py" => line.contains("os.system(") || (line.contains("subprocess.") && line.contains("shell=True")),
        "php" => (line.contains("shell_exec(") || line.contains("passthru(") || line.contains("system(") || line.contains("exec(")) && line.contains('$'),
        "js" | "ts" | "jsx" | "tsx" => (line.contains("child_process.exec(") || line.contains(".exec(")) && (line.contains("${") || line.contains("req.") || line.contains(" + ")),
        "go" => line.contains("exec.Command(\"sh\", \"-c\"") || line.contains("exec.Command(\"bash\", \"-c\""),
        _ => false,
    }
}

fn is_insecure_deserialization_line(line: &str, ext: &str) -> bool {
    match ext {
        "py" => line.contains("pickle.loads(") || line.contains("pickle.load(") || (line.contains("yaml.load(") && !line.contains("SafeLoader") && !line.contains("safe_load")),
        "php" => line.contains("unserialize(") && line.contains('$'),
        _ => false,
    }
}

fn is_insecure_tls_line(line: &str) -> bool {
    line.contains("verify=False")
        || line.contains("InsecureSkipVerify: true")
        || line.contains("rejectUnauthorized: false")
        || line.contains("danger_accept_invalid_certs(true)")
        || line.contains("CURLOPT_SSL_VERIFYPEER, false")
        || line.contains("CURLOPT_SSL_VERIFYPEER, 0")
}

fn is_blade_unescaped_xss(line: &str, path: &str) -> bool {
    let p = normalize_path(path);
    if !p.ends_with(".blade.php") {
        return false;
    }
    line.contains("{!!")
        && line.contains("$")
        && !line.contains("clean(")
        && !line.contains("Purifier")
        && !line.contains("e(")
        && !line.contains("csrf")
}

fn is_weak_crypto_password(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    (l.contains("password") || l.contains("passwd") || l.contains("secret"))
        && (l.contains("md5(") || l.contains("sha1(") || l.contains("hashlib.md5(") || l.contains("hashlib.sha1("))
}

fn is_path_traversal_line(line: &str) -> bool {
    let has_sink = line.contains("sendFile(")
        || line.contains("fs.readFile(")
        || line.contains("file_get_contents(")
        || line.contains("readFileSync(");
    let has_user_input = line.contains("req.query")
        || line.contains("req.params")
        || line.contains("req.body")
        || line.contains("$_GET")
        || line.contains("$_POST")
        || line.contains("$_REQUEST");
    has_sink && has_user_input
}

fn file_ext(path: &str) -> &str {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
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
    if name == ".env" || name == ".env.production" || name == "Dockerfile" {
        return true;
    }
    matches!(
        path.extension().and_then(|e| e.to_str()).unwrap_or(""),
        "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "php" | "go" | "java" | "kt" | "rb" | "cs" | "sh" | "sql" | "json" | "toml" | "yml" | "yaml"
    )
}

pub fn score_findings_for_repo(files_scanned: usize, findings: &[Finding]) -> u8 {
    let mut seen: HashSet<(&str, &'static str)> = HashSet::new();
    let mut penalty = 0.0f64;
    for f in findings {
        if seen.insert((f.file.as_str(), f.rule)) {
            penalty += match f.severity {
                Severity::Critical => 20.0,
                Severity::High => 10.0,
                Severity::Medium => 3.0,
            };
        }
    }
    if penalty == 0.0 {
        return 100;
    }
    if files_scanned <= 100 {
        (100.0 - penalty).max(0.0).round() as u8
    } else {
        let scale = (files_scanned as f64 / 100.0).log2().max(1.0);
        (100.0 - penalty / scale).clamp(5.0, 99.0).round() as u8
    }
}

pub fn score_findings(findings: &[Finding]) -> u8 {
    score_findings_for_repo(1, findings)
}

pub fn scan_content(file_path: &str, content: &str) -> Vec<Finding> {
    if is_test_or_docs_file(file_path) {
        return Vec::new();
    }
    let ext = file_ext(file_path);
    let is_tooling = is_local_tooling_file(file_path);
    let is_rs = ext == "rs";
    let mut in_rust_tests = false;
    let mut findings = Vec::new();
    let mut prev_line: Option<&str> = None;

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if is_rs && trimmed.starts_with("#[cfg(test)]") {
            in_rust_tests = true;
            prev_line = Some(line);
            continue;
        }
        if in_rust_tests {
            prev_line = Some(line);
            continue;
        }
        if is_comment_line(line) || has_inline_ignore(line, prev_line) {
            prev_line = Some(line);
            continue;
        }

        let push = |findings: &mut Vec<Finding>, rule: &'static str, severity: Severity, msg: &str, fix: &str| {
            findings.push(Finding {
                file: file_path.to_string(),
                line: line_no,
                rule,
                severity,
                message: msg.to_string(),
                auto_fix: fix.to_string(),
                snippet: redact_snippet(line),
            });
        };

        if !is_detector_line(line) && has_secret_pattern(line) {
            push(
                &mut findings,
                "exposed_api_secret",
                Severity::Critical,
                "Hardcoded API key, token, or private key found in source code",
                "Move secret to .env and read via environment variable",
            );
        }
        if !is_tooling
            && !is_detector_line(line)
            && !is_validation_or_comparison_line(line)
            && (line.contains("http://localhost") || line.contains("http://127.0.0.1"))
        {
            push(
                &mut findings,
                "hardcoded_localhost",
                Severity::Medium,
                "Hardcoded localhost URL may break after deploying to production",
                "Replace with an environment-based URL (APP_URL) or relative path",
            );
        }
        if !is_detector_line(line)
            && (line.contains("dangerouslySetInnerHTML")
                || has_real_eval_call(line)
                || (line.contains(".innerHTML")
                    && line.contains('=')
                    && !is_static_inner_html(line)
                    && !is_sanitized_inner_html(line)))
        {
            push(
                &mut findings,
                "unsafe_xss_or_eval",
                Severity::High,
                "Unsafe DOM injection or eval() detected",
                "Sanitize HTML with DOMPurify or avoid eval() on dynamic input",
            );
        }
        if is_blade_unescaped_xss(line, file_path) {
            push(
                &mut findings,
                "blade_unescaped_xss",
                Severity::High,
                "Unescaped Laravel Blade output ({!! !!}) may allow XSS",
                "Use {{ $var }} or sanitize with HTML Purifier before rendering",
            );
        }
        if !is_detector_line(line)
            && (line.contains("Access-Control-Allow-Origin: *") || line.contains("allow_any_origin"))
        {
            push(
                &mut findings,
                "wildcard_cors",
                Severity::High,
                "Wildcard CORS allows any origin to make requests",
                "Restrict allowed origins to explicit trusted domains",
            );
        }
        if !is_detector_line(line) && is_sql_injection_line(line, ext) {
            push(
                &mut findings,
                "sql_injection_risk",
                Severity::Critical,
                "Dynamic string interpolation inside SQL query",
                "Use parameterized queries / prepared statements instead of interpolation",
            );
        }
        if !is_detector_line(line) && is_command_injection_line(line, ext) {
            push(
                &mut findings,
                "command_injection_risk",
                Severity::Critical,
                "Shell command execution with dynamic input detected",
                "Pass arguments as an array and avoid shell=True / shell string interpolation",
            );
        }
        if !is_detector_line(line) && is_insecure_deserialization_line(line, ext) {
            push(
                &mut findings,
                "insecure_deserialization",
                Severity::Critical,
                "Unsafe deserialization (pickle/yaml.load/unserialize) detected",
                "Use JSON, yaml.safe_load(), or explicit schema validation",
            );
        }
        if !is_detector_line(line) && is_insecure_tls_line(line) {
            push(
                &mut findings,
                "insecure_tls_verify",
                Severity::High,
                "TLS certificate verification is disabled",
                "Re-enable TLS certificate validation for production requests",
            );
        }
        if !is_detector_line(line) && is_weak_crypto_password(line) {
            push(
                &mut findings,
                "weak_crypto_hash",
                Severity::High,
                "Weak hash algorithm (MD5/SHA1) used with password or secret",
                "Use Argon2id, bcrypt, or scrypt for password hashing",
            );
        }
        if !is_detector_line(line) && is_path_traversal_line(line) {
            push(
                &mut findings,
                "path_traversal_risk",
                Severity::High,
                "User-controlled input passed directly to filesystem read/send",
                "Canonicalize paths and enforce an allowlisted base directory",
            );
        }
        if !is_detector_line(line) && (line.contains("APP_DEBUG=true") || line.contains("DEBUG = True")) {
            push(
                &mut findings,
                "debug_mode_enabled",
                Severity::High,
                "Debug mode is enabled",
                "Set APP_DEBUG=false / DEBUG = False in production",
            );
        }
        if is_rs && !is_detector_line(line) && line.contains(".unwrap()") {
            push(
                &mut findings,
                "rust_unwrap_panic",
                Severity::Medium,
                "Calling .unwrap() in production code can panic on bad input",
                "Propagate errors with ? or handle None/Err explicitly",
            );
        }

        prev_line = Some(line);
    }

    findings
}

fn walk_dir(dir: &Path, files_scanned: &mut usize, findings: &mut Vec<Finding>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if should_skip_dir(name) {
                continue;
            }
            walk_dir(&path, files_scanned, findings)?;
        } else if is_scannable_file(&path) {
            if let Ok(content) = fs::read_to_string(&path) {
                *files_scanned += 1;
                findings.extend(scan_content(&path.to_string_lossy(), &content));
            }
        }
    }
    Ok(())
}

pub fn scan_directory(root: &Path) -> std::io::Result<ScanReport> {
    let mut files_scanned = 0usize;
    let mut findings = Vec::new();
    if root.join(".env").exists() {
        findings.push(Finding {
            file: ".env".to_string(),
            line: 1,
            rule: "committed_env_file",
            severity: Severity::Critical,
            message: ".env file present in repository root".to_string(),
            auto_fix: "Add .env to .gitignore and keep only .env.example".to_string(),
            snippet: ".env".to_string(),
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
    fn detects_real_secrets_and_ignores_error_codes_and_public_keys() {
        let bad = "const KEY = \"sk_live_51N9x8a2b3c4d5e6f7g8h9i\";";
        assert!(scan_content("src/app.js", bad).iter().any(|f| f.rule == "exposed_api_secret"));

        let err_code = "return Err(\"PAYMOB_SECRET_KEY_MISSING\");";
        assert!(scan_content("src/doctor.rs", err_code).iter().all(|f| f.rule != "exposed_api_secret"));

        let algolia = "const algoliaApiKey = \"a1b2c3d4e5f6g7h8i9j0\";";
        assert!(scan_content("src/search.js", algolia).iter().all(|f| f.rule != "exposed_api_secret"));
    }

    #[test]
    fn ignores_benches_docs_and_localhost_validation_checks() {
        assert!(scan_content("axum/benches/benches.rs", "let x = foo.unwrap();").is_empty());
        assert!(scan_content("docs/js/termynal.js", "el.innerHTML = userInput;").is_empty());
        let check = "if trimmed.starts_with(\"http://127.0.0.1\") { warn(); }";
        assert!(scan_content("src/doctor.rs", check).iter().all(|f| f.rule != "hardcoded_localhost"));
    }

    #[test]
    fn detects_php_python_and_go_vulnerabilities() {
        let php_sql = "DB::raw(\"SELECT * FROM users WHERE id = $id\");";
        assert!(scan_content("app/User.php", php_sql).iter().any(|f| f.rule == "sql_injection_risk"));

        let php_blade = "<div>{!! $comment->body !!}</div>";
        assert!(scan_content("resources/views/show.blade.php", php_blade).iter().any(|f| f.rule == "blade_unescaped_xss"));

        let py_cmd = "subprocess.run(cmd, shell=True)";
        assert!(scan_content("app/run.py", py_cmd).iter().any(|f| f.rule == "command_injection_risk"));

        let py_pickle = "data = pickle.loads(raw_bytes)";
        assert!(scan_content("app/load.py", py_pickle).iter().any(|f| f.rule == "insecure_deserialization"));

        let go_tls = "TLSClientConfig: &tls.Config{InsecureSkipVerify: true}";
        assert!(scan_content("pkg/client.go", go_tls).iter().any(|f| f.rule == "insecure_tls_verify"));
    }

    #[test]
    fn respects_inline_shipcheck_ignore() {
        let code = "let x = foo.unwrap(); // shipcheck:ignore";
        assert!(scan_content("src/main.rs", code).is_empty());
    }
}
