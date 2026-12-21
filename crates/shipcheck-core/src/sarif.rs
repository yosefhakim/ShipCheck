//! Minimal dependency-free SARIF 2.1.0 serializer for GitHub Security tab.

#[derive(Debug, Clone)]
pub struct SarifResult {
    pub rule_id: String,
    pub level: String, // "error" | "warning" | "note"
    pub message: String,
    pub uri: String,
    pub line: usize,
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn render_sarif(tool_version: &str, results: &[SarifResult]) -> String {
    let mut items = String::new();
    for (i, r) in results.iter().enumerate() {
        if i > 0 {
            items.push(',');
        }
        items.push_str(&format!(
            "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}",
            json_escape(&r.rule_id),
            json_escape(&r.level),
            json_escape(&r.message),
            json_escape(&r.uri),
            r.line.max(1)
        ));
    }
    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"ShipCheck\",\"version\":\"{}\",\"informationUri\":\"https://github.com/yosefhakim/ShipCheck\"}}}},\"results\":[{}]}}]}}",
        json_escape(tool_version),
        items
    )
}
