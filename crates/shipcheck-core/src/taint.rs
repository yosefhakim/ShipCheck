//! Lightweight intra-procedural taint & dataflow analyzer for ShipCheck v2.
//! Evaluates whether a dangerous sink receives untrusted input (source)
//! without an intervening sanitizer or parameterization step.

#[derive(Debug, Clone, PartialEq)]
pub struct TaintVerdict {
    pub rule: &'static str,
    pub has_source: bool,
    pub has_sanitizer: bool,
    pub confidence: f64,
    pub explanation: String,
}

const UNTRUSTED_SOURCES: &[&str] = &[
    "$_get",
    "$_post",
    "$_request",
    "$_cookie",
    "$_server",
    "req.query",
    "req.params",
    "req.body",
    "req.headers",
    "request.args",
    "request.form",
    "request.json",
    "request.get(",
    "input(",
    "std::env::args",
    "r.url.query",
    "c.query(",
    "c.param(",
    "userinput",
    "user_input",
];

const SANITIZERS: &[&str] = &[
    "prepare(",
    "prepared",
    "bind_param",
    "bindparam",
    "bind(",
    "parameterized",
    "escape(",
    "htmlspecialchars",
    "dompurify",
    "sanitize",
    "textcontent",
    "e(",
    "quote(",
    "validator",
    "parse::<",
    "strconv.atoi",
    "int(",
];

/// Analyzes a code window (e.g., surrounding function lines) for a given rule.
pub fn analyze_window(rule: &'static str, window: &str) -> TaintVerdict {
    let lower = window.to_ascii_lowercase();
    let matched_source = UNTRUSTED_SOURCES.iter().copied().find(|s| lower.contains(s));
    let matched_sanitizer = SANITIZERS.iter().copied().find(|s| lower.contains(s));

    let has_source = matched_source.is_some();
    let has_sanitizer = matched_sanitizer.is_some();

    let (confidence, explanation) = match (has_source, has_sanitizer) {
        (true, false) => (
            0.92,
            format!(
                "untrusted source '{}' flows near sink without detected sanitizer",
                matched_source.unwrap_or("unknown")
            ),
        ),
        (true, true) => (
            0.35,
            format!(
                "source '{}' found alongside sanitizer '{}' — verify coverage",
                matched_source.unwrap_or("unknown"),
                matched_sanitizer.unwrap_or("unknown")
            ),
        ),
        (false, true) => (
            0.20,
            format!(
                "no untrusted source detected and sanitizer '{}' is present",
                matched_sanitizer.unwrap_or("unknown")
            ),
        ),
        (false, false) => (
            0.45,
            "dangerous sink pattern found without obvious local untrusted source".to_string(),
        ),
    };

    TaintVerdict {
        rule,
        has_source,
        has_sanitizer,
        confidence,
        explanation,
    }
}
