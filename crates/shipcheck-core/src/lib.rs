//! ShipCheck Core v2.0 Engine — High-precision, context-aware pre-deployment
//! security & reliability scanner across Rust, PHP/Laravel, JS/TS, Python, Go,
//! Java, Ruby, C#, Shell, SQL, Dockerfile, and config files.
//!
//! Features:
//! - Shannon entropy secret scoring + provider prefixes + public-key allowlist
//! - Error-code literal filtering (UPPER_SNAKE & snake_case constants)
//! - UTF-8 safe secret redaction in snippets
//! - Smart exclusion of docs, benches, examples, tests, lockfiles, minified JS
//! - .shipcheckignore & inline `// shipcheck:ignore` suppressions
//! - 18 high-signal security rules incl. SSRF, Open Redirect, JWT none, SSTI,
//!   hardcoded DB URIs, SQLi, Command Injection, Deserialization, XSS, TLS

pub mod context;
pub mod confidence;
pub mod secrets;
pub mod taint;
pub mod sarif;
pub mod mcp;
pub mod osv;
pub mod ast_lite;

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

/// Safely truncates a string by Unicode scalar values (never panics on UTF-8).
fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut it = s.chars();
    let collected: String = it.by_ref().take(max_chars).collect();
    if it.next().is_some() {
        format!("{}...", collected)
    } else {
        collected
    }
}

/// Redacts potentially sensitive assigned values safely on UTF-8 boundaries.
pub fn redact_snippet(line: &str) -> String {
    let trimmed = line.trim();
    let mut out = truncate_chars(trimmed, 140);
    if let Some(val) = extract_assigned_value(&out) {
        if val.chars().count() >= 18
            && shannon_entropy(val) >= 3.2
            && !is_placeholder_or_public(val, &out)
        {
            let prefix: String = val.chars().take(4).collect();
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

fn is_detector_or_example_field(line: &str) -> bool {
    let t = line.trim_start();
    line.contains(".contains(\"")
        || line.contains(".find(\"")
        || line.contains(".split_once(\"")
        || t.starts_with("message:")
        || t.starts_with("auto_fix:")
        || t.starts_with("rule:")
        || t.starts_with("example:")
        || t.starts_with("examples:")
}

fn normalize_path(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn is_lockfile_or_minified(path: &str) -> bool {
    let p = normalize_path(path);
    let name = p.rsplit('/').next().unwrap_or(&p);
    matches!(
        name,
        "pnpm-lock.yaml"
            | "package-lock.json"
            | "yarn.lock"
            | "composer.lock"
            | "cargo.lock"
            | "poetry.lock"
            | "go.sum"
            | "pipfile.lock"
            | "gemfile.lock"
            | "bun.lockb"
            | "highlight.js"
    ) || name.ends_with(".min.js")
        || name.ends_with(".min.css")
        || name.ends_with(".bundle.js")
        || name.ends_with(".chunk.js")
        || (name.starts_with("jquery") && name.ends_with(".js"))
}

fn is_test_or_docs_file(path: &str) -> bool {
    let p = format!("/{}", normalize_path(path).trim_start_matches('/'));
    if is_lockfile_or_minified(&p) {
        return true;
    }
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
        || p.contains("playwright.config.")
        || p.contains("cypress.config.")
        || p.contains("jest.config.")
        || p.contains("vitest.config.")
        || p.contains("playwright-visual-regression")
        || p.ends_with("evals.json")
}

fn is_local_tooling_file(path: &str) -> bool {
    let p = format!("/{}", normalize_path(path).trim_start_matches('/'));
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

fn has_env_fallback(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("env(")
        || l.contains("env::var")
        || l.contains("std::env")
        || l.contains("process.env")
        || l.contains("os.getenv")
        || l.contains("os.environ")
        || l.contains("getenv(")
}

fn is_error_code_literal(val: &str) -> bool {
    if val.len() < 6 {
        return false;
    }
    let snake = val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let lower = val.to_ascii_lowercase();
    snake
        && (lower.ends_with("_missing")
            || lower.ends_with("_invalid")
            || lower.ends_with("_error")
            || lower.ends_with("_required")
            || lower.ends_with("_empty")
            || lower.ends_with("_not_found")
            || lower.ends_with("_failed")
            || lower.ends_with("_expired")
            || lower.starts_with("err_")
            || lower.starts_with("code_"))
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
        || l.contains("const code_")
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
        "...", "secret_here", "api_key_here", "password", "sha512-", "sha256-", "integrity",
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
    let lower = line.to_ascii_lowercase();
    if is_public_key_context(line, "") || lower.contains("integrity:") {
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
    // 3) Assigned secret keyword with real entropy (excludes env lookups & error codes)
    let has_keyword = lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("secret_key")
        || lower.contains("client_secret")
        || lower.contains("access_token")
        || lower.contains("auth_token")
        || lower.contains("db_password")
        || lower.contains("jwt_secret");

    if has_keyword && !has_env_fallback(line) {
        if let Some(val) = extract_assigned_value(line) {
            if val.chars().count() >= 10
                && !is_placeholder_or_public(val, line)
                && shannon_entropy(val) >= 3.0
            {
                return true;
            }
        }
    }
    false
}

fn has_hardcoded_db_uri(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if has_env_fallback(line) {
        return false;
    }
    for scheme in ["postgres://", "postgresql://", "mysql://", "mongodb+srv://", "redis://"] {
        if let Some((_, after)) = lower.split_once(scheme) {
            if let Some((creds, _)) = after.split_once('@') {
                if let Some((_, pass)) = creds.split_once(':') {
                    if pass.len() >= 6
                        && !pass.contains("localhost")
                        && !is_placeholder_or_public(pass, line)
                    {
                        return true;
                    }
                }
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
        let r = right
            .trim_start()
            .trim_start_matches('=')
            .trim_start()
            .trim_end_matches(';')
            .trim();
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
    line.contains("${")
        || line.contains("format!(\"")
        || line.contains("f\"")
        || line.contains("f'")
        || (ext == "php"
            && (line.contains("DB::raw(") || line.contains("query("))
            && line.contains('$'))
        || (ext == "go" && line.contains("fmt.Sprintf("))
        || (matches!(ext, "js" | "ts" | "jsx" | "tsx") && line.contains(" + ") && line.contains("req."))
        || (ext == "py" && (line.contains(".format(") || line.contains(" % ")))
}

fn is_command_injection_line(line: &str, ext: &str) -> bool {
    match ext {
        "py" => {
            line.contains("os.system(")
                || (line.contains("subprocess.") && line.contains("shell=True"))
        }
        "php" => {
            (line.contains("shell_exec(")
                || line.contains("passthru(")
                || line.contains("system(")
                || line.contains("exec("))
                && line.contains('$')
        }
        "js" | "ts" | "jsx" | "tsx" => {
            (line.contains("child_process.exec(") || line.contains(".exec("))
                && (line.contains("${") || line.contains("req.") || line.contains(" + "))
        }
        "go" => {
            line.contains("exec.Command(\"sh\", \"-c\"")
                || line.contains("exec.Command(\"bash\", \"-c\"")
        }
        _ => false,
    }
}

fn is_insecure_deserialization_line(line: &str, ext: &str) -> bool {
    match ext {
        "py" => {
            line.contains("pickle.loads(")
                || line.contains("pickle.load(")
                || (line.contains("yaml.load(")
                    && !line.contains("SafeLoader")
                    && !line.contains("safe_load"))
        }
        "php" => line.contains("unserialize(") && line.contains('$'),
        _ => false,
    }
}

fn is_insecure_tls_line(line: &str) -> bool {
    if line.contains("sslmode === 'no-verify'") {
        return false;
    }
    line.contains("verify=False")
        || line.contains("InsecureSkipVerify: true")
        || line.contains("rejectUnauthorized: false")
        || line.contains("danger_accept_invalid_certs(true)")
        || line.contains("CURLOPT_SSL_VERIFYPEER, false")
        || line.contains("CURLOPT_SSL_VERIFYPEER, 0")
}

fn is_blade_unescaped_xss(line: &str, path: &str) -> bool {
    if !normalize_path(path).ends_with(".blade.php") {
        return false;
    }
    line.contains("{!!")
        && line.contains('$')
        && !line.contains("clean(")
        && !line.contains("Purifier")
        && !line.contains("e(")
        && !line.contains("csrf")
        && !line.contains("toHtml(")
        && !line.contains("$tag === 'form'")
}

fn is_weak_crypto_password(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    (l.contains("password") || l.contains("passwd") || l.contains("secret"))
        && (l.contains("md5(")
            || l.contains("sha1(")
            || l.contains("hashlib.md5(")
            || l.contains("hashlib.sha1("))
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

fn is_ssrf_line(line: &str) -> bool {
    let has_sink = line.contains("fetch(")
        || line.contains("axios.get(")
        || line.contains("axios.post(")
        || line.contains("requests.get(")
        || line.contains("curl_setopt(")
        || line.contains("http.Get(");
    let has_user_input = line.contains("req.query")
        || line.contains("req.body.url")
        || line.contains("req.params")
        || line.contains("request.args")
        || line.contains("$_GET[")
        || line.contains("$_POST[");
    has_sink && has_user_input
}

fn is_open_redirect_line(line: &str) -> bool {
    (line.contains("res.redirect(")
        && (line.contains("req.query") || line.contains("req.params") || line.contains("req.body")))
        || (line.contains("redirect(") && (line.contains("$_GET[") || line.contains("request.args")))
}

fn is_jwt_weak_line(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("algorithm: 'none'")
        || l.contains("algorithm: \"none\"")
        || l.contains("algorithms: ['none']")
        || l.contains("verify_signature\": false")
        || l.contains("verify_signature': false")
        || (l.contains("jwt.decode(") && l.contains("verify=false"))
}

fn is_prototype_pollution_line(line: &str) -> bool {
    (line.contains(".__proto__") || line.contains("[\"__proto__\"]") || line.contains("['__proto__']"))
        && line.contains('=')
        && !is_validation_or_comparison_line(line)
}

fn is_ssti_line(line: &str, ext: &str) -> bool {
    ext == "py"
        && line.contains("render_template_string(")
        && (line.contains("request.") || line.contains("f\"") || line.contains("f'") || line.contains(" + "))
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
    if is_lockfile_or_minified(&path.to_string_lossy()) {
        return false;
    }
    matches!(
        path.extension().and_then(|e| e.to_str()).unwrap_or(""),
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "py"
            | "php"
            | "go"
            | "java"
            | "kt"
            | "rb"
            | "cs"
            | "sh"
            | "sql"
            | "json"
            | "toml"
            | "yml"
            | "yaml"
    )
}

fn load_shipcheckignore(root: &Path) -> Vec<String> {
    let p = root.join(".shipcheckignore");
    let Ok(text) = fs::read_to_string(p) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| normalize_path(l))
        .collect()
}

fn is_ignored_by_file(path: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let norm = normalize_path(path);
    patterns.iter().any(|pat| {
        let trimmed = pat.trim_matches('*');
        !trimmed.is_empty() && norm.contains(trimmed)
    })
}

pub fn score_findings_for_repo(files_scanned: usize, findings: &[Finding]) -> u8 {
    let mut seen: HashSet<(&str, &'static str)> = HashSet::new();
    let mut penalty = 0.0f64;
    let mut unwrap_penalty = 0.0f64;

    for f in findings {
        if !seen.insert((f.file.as_str(), f.rule)) {
            continue;
        }
        if f.rule == "rust_unwrap_panic" {
            // Cap unwrap-only reliability penalties so mature Rust repos stay realistically scored.
            if unwrap_penalty < 15.0 {
                let add = 1.5f64.min(15.0 - unwrap_penalty);
                unwrap_penalty += add;
                penalty += add;
            }
            continue;
        }
        let base_penalty = match f.severity {
            Severity::Critical => 20.0,
            Severity::High => 10.0,
            Severity::Medium => 3.0,
        };
        let ctx_weight = context::classify_line(&f.file, &f.snippet).score_weight();
        let evidence_weight = match f.rule {
            "exposed_api_secret" | "hardcoded_db_connection" => {
                secrets::assess_secret(&f.file, &f.snippet).confidence.max(0.15)
            }
            "sql_injection_risk"
            | "command_injection_risk"
            | "unsafe_xss_or_eval"
            | "ssrf_risk"
            | "open_redirect_risk" => {
                taint::analyze_window(f.rule, &f.snippet).confidence.max(0.20)
            }
            _ => 1.0,
        };
        penalty += base_penalty * ctx_weight * evidence_weight;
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

        let det = is_detector_or_example_field(line);
        let push = |findings: &mut Vec<Finding>,
                    rule: &'static str,
                    severity: Severity,
                    msg: &str,
                    fix: &str| {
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

        if !det && has_secret_pattern(line) {
            push(
                &mut findings,
                "exposed_api_secret",
                Severity::Critical,
                "Hardcoded API key, token, or private key found in source code",
                "Move secret to .env and read via environment variable",
            );
        }
        if !det && has_hardcoded_db_uri(line) {
            push(
                &mut findings,
                "hardcoded_db_connection",
                Severity::Critical,
                "Hardcoded database connection URI with credentials detected",
                "Move DATABASE_URL into environment variables / secret manager",
            );
        }
        if !is_tooling
            && !det
            && !has_env_fallback(line)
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
        if !det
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
        if !det && (line.contains("Access-Control-Allow-Origin: *") || line.contains("allow_any_origin")) {
            push(
                &mut findings,
                "wildcard_cors",
                Severity::High,
                "Wildcard CORS allows any origin to make requests",
                "Restrict allowed origins to explicit trusted domains",
            );
        }
        if !det && is_sql_injection_line(line, ext) {
            push(
                &mut findings,
                "sql_injection_risk",
                Severity::Critical,
                "Dynamic string interpolation inside SQL query",
                "Use parameterized queries / prepared statements instead of interpolation",
            );
        }
        if !det && is_command_injection_line(line, ext) {
            push(
                &mut findings,
                "command_injection_risk",
                Severity::Critical,
                "Shell command execution with dynamic input detected",
                "Pass arguments as an array and avoid shell=True / shell string interpolation",
            );
        }
        if !det && is_insecure_deserialization_line(line, ext) {
            push(
                &mut findings,
                "insecure_deserialization",
                Severity::Critical,
                "Unsafe deserialization (pickle/yaml.load/unserialize) detected",
                "Use JSON, yaml.safe_load(), or explicit schema validation",
            );
        }
        if !det && is_insecure_tls_line(line) {
            push(
                &mut findings,
                "insecure_tls_verify",
                Severity::High,
                "TLS certificate verification is disabled",
                "Re-enable TLS certificate validation for production requests",
            );
        }
        if !det && is_weak_crypto_password(line) {
            push(
                &mut findings,
                "weak_crypto_hash",
                Severity::High,
                "Weak hash algorithm (MD5/SHA1) used with password or secret",
                "Use Argon2id, bcrypt, or scrypt for password hashing",
            );
        }
        if !det && is_path_traversal_line(line) {
            push(
                &mut findings,
                "path_traversal_risk",
                Severity::High,
                "User-controlled input passed directly to filesystem read/send",
                "Canonicalize paths and enforce an allowlisted base directory",
            );
        }
        if !det && is_ssrf_line(line) {
            push(
                &mut findings,
                "ssrf_risk",
                Severity::High,
                "User-controlled URL passed to outbound HTTP client (SSRF risk)",
                "Validate scheme/host against an allowlist and block private/metadata IPs",
            );
        }
        if !det && is_open_redirect_line(line) {
            push(
                &mut findings,
                "open_redirect_risk",
                Severity::High,
                "User-controlled redirect destination may enable open redirect",
                "Allow only relative paths or explicitly allowlisted domains",
            );
        }
        if !det && is_jwt_weak_line(line) {
            push(
                &mut findings,
                "jwt_weak_secret_or_none",
                Severity::Critical,
                "JWT configured with unsigned 'none' algorithm or disabled signature verification",
                "Enforce strong explicit signing algorithms (RS256/EdDSA/HS256) and verify signatures",
            );
        }
        if !det && is_prototype_pollution_line(line) {
            push(
                &mut findings,
                "prototype_pollution_risk",
                Severity::High,
                "Direct __proto__ mutation detected (prototype pollution risk)",
                "Reject __proto__/constructor/prototype keys and use Object.create(null) or Map",
            );
        }
        if !det && is_ssti_line(line, ext) {
            push(
                &mut findings,
                "ss_template_injection_risk",
                Severity::Critical,
                "Dynamic input passed to render_template_string (SSTI risk)",
                "Render static templates from files and pass user data only as context variables",
            );
        }
        if !det && (line.contains("APP_DEBUG=true") || line.contains("DEBUG = True")) {
            push(
                &mut findings,
                "debug_mode_enabled",
                Severity::High,
                "Debug mode is enabled",
                "Set APP_DEBUG=false / DEBUG = False in production",
            );
        }
        if is_rs && !det && line.contains(".unwrap()") {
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

fn walk_dir(
    dir: &Path,
    ignores: &[String],
    files_scanned: &mut usize,
    findings: &mut Vec<Finding>,
) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let path_str = path.to_string_lossy();
        if is_ignored_by_file(&path_str, ignores) {
            continue;
        }
        if path.is_dir() {
            if should_skip_dir(name) {
                continue;
            }
            walk_dir(&path, ignores, files_scanned, findings)?;
        } else if is_scannable_file(&path) {
            if let Ok(content) = fs::read_to_string(&path) {
                *files_scanned += 1;
                findings.extend(scan_content(&path_str, &content));
            }
        }
    }
    Ok(())
}

pub fn scan_directory(root: &Path) -> std::io::Result<ScanReport> {
    let mut files_scanned = 0usize;
    let mut findings = Vec::new();
    let ignores = load_shipcheckignore(root);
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
    walk_dir(root, &ignores, &mut files_scanned, &mut findings)?;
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
    fn utf8_multibyte_redaction_never_panics() {
        let greek = "const SECRET_KEY = \"αβγκδεζηθικλμνξοπρστυφχψω\";";
        let out = redact_snippet(greek);
        assert!(out.contains("αβγκ"));
    }

    #[test]
    fn detects_real_secrets_and_ignores_error_codes_and_public_keys() {
        let bad = "const KEY = \"sk_live_51N9x8a2b3c4d5e6f7g8h9i\";";
        assert!(scan_content("src/app.js", bad)
            .iter()
            .any(|f| f.rule == "exposed_api_secret"));

        let err_code = "return Err(\"PAYMOB_SECRET_KEY_MISSING\");";
        assert!(scan_content("src/doctor.rs", err_code)
            .iter()
            .all(|f| f.rule != "exposed_api_secret"));

        let stripe_err = "const CODE_SECRET_KEY_REQUIRED = 'secret_key_required';";
        assert!(scan_content("lib/ErrorObject.php", stripe_err)
            .iter()
            .all(|f| f.rule != "exposed_api_secret"));

        let algolia = "const algoliaApiKey = \"a1b2c3d4e5f6g7h8i9j0\";";
        assert!(scan_content("src/search.js", algolia)
            .iter()
            .all(|f| f.rule != "exposed_api_secret"));
    }

    #[test]
    fn ignores_benches_docs_lockfiles_minified_and_env_fallbacks() {
        assert!(scan_content("axum/benches/benches.rs", "let x = foo.unwrap();").is_empty());
        assert!(scan_content("docs/js/termynal.js", "el.innerHTML = userInput;").is_empty());
        assert!(scan_content("pnpm-lock.yaml", "resolution: {integrity: sha512-abcdef}").is_empty());
        assert!(scan_content("public/jquery-3.2.1.min.js", "eval(x)").is_empty());
        assert!(scan_content("config/app.php", "'url' => env('APP_URL', 'http://localhost'),").is_empty());
    }

    #[test]
    fn detects_advanced_v2_vulnerabilities() {
        assert!(scan_content("app/proxy.js", "fetch(req.query.url)")
            .iter()
            .any(|f| f.rule == "ssrf_risk"));
        assert!(scan_content("app/auth.js", "res.redirect(req.query.next)")
            .iter()
            .any(|f| f.rule == "open_redirect_risk"));
        assert!(scan_content("app/jwt.py", "jwt.decode(tok, verify=False)")
            .iter()
            .any(|f| f.rule == "jwt_weak_secret_or_none"));
        assert!(scan_content("app/view.py", "render_template_string(request.args['q'])")
            .iter()
            .any(|f| f.rule == "ss_template_injection_risk"));
        assert!(scan_content("config/db.js", "const url = \"postgres://admin:S3curePr0dP@ss@db.example.com/app\";")
            .iter()
            .any(|f| f.rule == "hardcoded_db_connection"));
    }

    #[test]
    fn detects_php_python_and_go_vulnerabilities() {
        assert!(scan_content("app/User.php", "DB::raw(\"SELECT * FROM users WHERE id = $id\");")
            .iter()
            .any(|f| f.rule == "sql_injection_risk"));
        assert!(scan_content("resources/views/show.blade.php", "<div>{!! $comment->body !!}</div>")
            .iter()
            .any(|f| f.rule == "blade_unescaped_xss"));
        assert!(scan_content("app/run.py", "subprocess.run(cmd, shell=True)")
            .iter()
            .any(|f| f.rule == "command_injection_risk"));
        assert!(scan_content("pkg/client.go", "TLSClientConfig: &tls.Config{InsecureSkipVerify: true}")
            .iter()
            .any(|f| f.rule == "insecure_tls_verify"));
    }

    #[test]
    fn respects_inline_shipcheck_ignore() {
        assert!(scan_content("src/main.rs", "let x = foo.unwrap(); // shipcheck:ignore").is_empty());
    }

    #[test]
    fn caps_unwrap_penalty_for_large_rust_repos() {
        let findings: Vec<Finding> = (0..50)
            .map(|i| Finding {
                file: format!("src/f{}.rs", i),
                line: 1,
                rule: "rust_unwrap_panic",
                severity: Severity::Medium,
                message: String::new(),
                auto_fix: String::new(),
                snippet: String::new(),
            })
            .collect();
        assert!(score_findings_for_repo(50, &findings) >= 85);
    }

    #[test]
    fn shipcheckignore_matches_substrings() {
        let pats = vec!["generated/".to_string()];
        assert!(is_ignored_by_file("src/generated/api.rs", &pats));
        assert!(!is_ignored_by_file("src/main.rs", &pats));
    }
}


#[cfg(test)]
mod v2_brain_tests {
    use super::context::{classify_line, classify_path, FindingContext};
    use super::secrets::assess_secret;
    use super::taint::analyze_window;
    use super::sarif::{render_sarif, SarifResult};
    use super::mcp::handle_mcp_request;

    #[test]
    fn context_classifies_without_hiding() {
        assert_eq!(classify_path("src/auth.rs"), FindingContext::Production);
        assert_eq!(classify_path("database/factories/UserFactory.php"), FindingContext::Factory);
        assert_eq!(classify_path("packages/next/src/compiled/semver/index.js"), FindingContext::VendoredBundle);
        assert_eq!(classify_line("package.json", r#""DATABASE_URL=${DATABASE_URL:-postgres://localhost:5432/db}""#), FindingContext::ConfigFallback);
    }

    #[test]
    fn secret_classifier_separates_env_names_from_real_tokens() {
        let env_name = assess_secret("rust/client.rs", r#"if meta.auth_env == "DASHSCOPE_API_KEY" {"#);
        assert!(!env_name.is_likely_real);

        let i18n = assess_secret("src/i18n/locales/ko.json", r#""apiKeyPlaceholder": "GeminiKeyHere123456""#);
        assert!(!i18n.is_likely_real);

        let fake_tok = format!("{}{}", "sk_live_", "51TestToken99887766554433");
        let line = format!("let key = \"{fake_tok}\";");
        let live = assess_secret("src/pay.rs", &line);
        assert!(live.is_likely_real);
        assert!(live.confidence >= 0.90);
    }

    #[test]
    fn taint_tracks_source_and_sanitizer() {
        let risky = analyze_window("sql_injection_risk", "let q = format!(\"SELECT * FROM u WHERE id={}\", req.query.id);");
        assert!(risky.has_source && !risky.has_sanitizer && risky.confidence > 0.85);

        let safe = analyze_window("sql_injection_risk", "db.prepare(\"SELECT * FROM u WHERE id=?\").bind(req.query.id);");
        assert!(safe.has_source && safe.has_sanitizer && safe.confidence < 0.50);
    }

    #[test]
    fn sarif_outputs_valid_v2_1_0_header() {
        let s = render_sarif("2.0.0", &[SarifResult {
            rule_id: "sql_injection_risk".to_string(),
            level: "error".to_string(),
            message: "Untrusted input flows into SQL".to_string(),
            uri: "src/db.rs".to_string(),
            line: 42,
        }]);
        assert!(s.contains("\"version\":\"2.1.0\""));
        assert!(s.contains("sql_injection_risk"));
    }

    #[test]
    fn mcp_handles_initialize_tools_list_and_call() {
        let init = handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#).unwrap();
        assert!(init.contains("shipcheck-mcp"));
        let list = handle_mcp_request(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        assert!(list.contains("shipcheck_assess_secret"));
        assert!(list.contains("shipcheck_analyze_taint"));
        let call = handle_mcp_request(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shipcheck_assess_secret","arguments":{"path":"src/i18n/en.json","line":"apiKeyPlaceholder"}}}"#).unwrap();
        assert!(call.contains("is_likely_real=false"));
    }
}


#[cfg(test)]
mod v2_scoring_and_osv_tests {
    use super::ast_lite::{is_comment_line, rust_cfg_test_start_line, strip_inline_comment};
    use super::osv::{build_osv_batch_json, parse_cargo_lock, parse_go_mod, parse_requirements_txt};
    use super::{score_findings_for_repo, Finding, Severity};

    #[test]
    fn parses_manifests_and_builds_osv_batch() {
        let cargo = "[[package]]\nname = \"serde\"\nversion = \"1.0.215\"\n";
        let pkgs = parse_cargo_lock(cargo);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "serde");
        assert!(build_osv_batch_json(&pkgs).contains("crates.io"));

        let py = parse_requirements_txt("requests==2.32.0 # pinned\n");
        assert_eq!(py.len(), 1);
        assert_eq!(py[0].ecosystem, "PyPI");

        let go = parse_go_mod("require (\n\tgithub.com/gin-gonic/gin v1.10.0\n)\n");
        assert_eq!(go.len(), 1);
        assert_eq!(go[0].version, "1.10.0");
    }

    #[test]
    fn ast_lite_strips_comments_and_finds_cfg_test() {
        assert!(is_comment_line("   // comment"));
        assert_eq!(strip_inline_comment("let url = \"http://a//b\"; // tail").trim(), "let url = \"http://a//b\";");
        assert_eq!(rust_cfg_test_start_line("fn main() {}\n#[cfg(test)]\nmod tests {}"), Some(2));
    }

    #[test]
    fn weighted_scoring_penalizes_production_more_than_bundle() {
        let prod = vec![Finding {
            file: "src/auth.rs".to_string(),
            line: 10,
            rule: "sql_injection_risk",
            severity: Severity::Critical,
            message: "sqli".to_string(),
            auto_fix: "bind".to_string(),
            snippet: "db.query(req.query.id)".to_string(),
        }];
        let bundle = vec![Finding {
            file: "packages/next/src/compiled/semver/index.js".to_string(),
            line: 1,
            rule: "sql_injection_risk",
            severity: Severity::Critical,
            message: "sqli".to_string(),
            auto_fix: "bind".to_string(),
            snippet: "var x = 1;".to_string(),
        }];
        assert!(score_findings_for_repo(10, &prod) < score_findings_for_repo(10, &bundle));
    }
}
