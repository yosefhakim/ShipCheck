//! Semantic + mathematical secret classifier for ShipCheck v2.
//! Distinguishes real credentials from env-var names, shell fallbacks,
//! i18n placeholder strings, and equality comparisons.

#[derive(Debug, Clone, PartialEq)]
pub struct SecretAssessment {
    pub is_likely_real: bool,
    pub confidence: f64,
    pub entropy: f64,
    pub reason: String,
}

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

pub fn char_class_count(s: &str) -> usize {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    for ch in s.chars() {
        if ch.is_ascii_lowercase() {
            lower = true;
        } else if ch.is_ascii_uppercase() {
            upper = true;
        } else if ch.is_ascii_digit() {
            digit = true;
        } else {
            symbol = true;
        }
    }
    (lower as usize) + (upper as usize) + (digit as usize) + (symbol as usize)
}

/// True for environment variable names / constants like "DASHSCOPE_API_KEY".
pub fn is_all_caps_identifier(val: &str) -> bool {
    if val.len() < 4 {
        return false;
    }
    val.chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && val.contains('_')
}

/// True for known live secret prefixes from major providers.
pub fn has_known_provider_prefix(val: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk_live_",
        "rk_live_",
        "pk_live_",
        "sk-proj-",
        "sk-ant-",
        "ghp_",
        "gho_",
        "ghs_",
        "github_pat_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "AIza",
        "egy_live_",
    ];
    PREFIXES.iter().any(|p| val.starts_with(p))
}

pub fn is_placeholder_value(val: &str) -> bool {
    let l = val.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "example",
        "placeholder",
        "changeme",
        "your_",
        "your-",
        "dummy",
        "sample",
        "redacted",
        "todo",
        "replace_me",
        "insert_",
        "secret_key_required",
        "not_set",
        "xxxx",
    ];
    WORDS.iter().any(|w| l.contains(w))
}

fn extract_quoted_value(line: &str) -> Option<&str> {
    for quote in ['"', '\''] {
        if let Some(start) = line.find(quote) {
            let rest = &line[start + 1..];
            if let Some(end) = rest.find(quote) {
                return Some(&rest[..end]);
            }
        }
    }
    None
}

/// Evaluates whether a line containing a secret-like pattern represents a
/// genuine credential or a harmless identifier / placeholder / comparison.
pub fn assess_secret(path: &str, line: &str) -> SecretAssessment {
    let lower_path = path.to_ascii_lowercase();
    let lower_line = line.to_ascii_lowercase();

    if lower_path.contains("/i18n/")
        || lower_path.contains("/locales/")
        || lower_line.contains("placeholder")
    {
        return SecretAssessment {
            is_likely_real: false,
            confidence: 0.10,
            entropy: 0.0,
            reason: "i18n locale or UI placeholder key".to_string(),
        };
    }

    if lower_line.contains("${") && lower_line.contains(":-") {
        return SecretAssessment {
            is_likely_real: false,
            confidence: 0.15,
            entropy: 0.0,
            reason: "shell parameter fallback expression".to_string(),
        };
    }

    let val = extract_quoted_value(line).unwrap_or("");
    let entropy = shannon_entropy(val);
    let classes = char_class_count(val);

    if has_known_provider_prefix(val) && val.len() >= 16 {
        return SecretAssessment {
            is_likely_real: true,
            confidence: 0.98,
            entropy,
            reason: "matches known live provider token prefix".to_string(),
        };
    }

    if is_all_caps_identifier(val) {
        return SecretAssessment {
            is_likely_real: false,
            confidence: 0.08,
            entropy,
            reason: format!("UPPER_SNAKE_CASE identifier ({val}), likely env-var or constant name"),
        };
    }

    if is_placeholder_value(val) {
        return SecretAssessment {
            is_likely_real: false,
            confidence: 0.10,
            entropy,
            reason: "placeholder or documentation example value".to_string(),
        };
    }

    if line.contains("==") || line.contains("!=") || line.contains("===") || line.contains("!==") {
        return SecretAssessment {
            is_likely_real: false,
            confidence: 0.25,
            entropy,
            reason: "equality comparison rather than secret assignment".to_string(),
        };
    }

    if val.len() >= 20 && entropy >= 3.6 && classes >= 3 {
        return SecretAssessment {
            is_likely_real: true,
            confidence: 0.88,
            entropy,
            reason: format!("high entropy ({entropy:.2}) with {classes} character classes"),
        };
    }

    SecretAssessment {
        is_likely_real: false,
        confidence: 0.30,
        entropy,
        reason: format!("low entropy ({entropy:.2}) or short literal ({} chars)", val.len()),
    }
}
