//! Model Context Protocol (MCP) JSON-RPC 2.0 handler over stdio for ShipCheck v2.
//! Zero extra SDK dependencies — works with Claude Desktop, Cursor, Windsurf,
//! VS Code, and Gemini CLI directly.

use crate::confidence::ConfidenceReport;
use crate::secrets::assess_secret;
use crate::taint::analyze_window;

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

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after[1..].chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => out.push(other),
                None => break,
            },
            '"' => return Some(out),
            _ => out.push(c),
        }
    }
    None
}

fn extract_json_id(json: &str) -> String {
    let needle = "\"id\"";
    if let Some(pos) = json.find(needle) {
        let rest = &json[pos + needle.len()..];
        if let Some(colon) = rest.find(':') {
            let after = rest[colon + 1..].trim_start();
            let end = after
                .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
                .unwrap_or(after.len());
            let token = after[..end].trim();
            if !token.is_empty() {
                return token.to_string();
            }
        }
    }
    "null".to_string()
}

/// Handles a single JSON-RPC 2.0 MCP line and returns an optional JSON response.
pub fn handle_mcp_request(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let method = extract_json_str(trimmed, "method")?;
    let id = extract_json_id(trimmed);

    match method.as_str() {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"shipcheck-mcp\",\"version\":\"2.0.0\"}}}}}}"
        )),
        "notifications/initialized" => None,
        "ping" => Some(format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{}}}}")),
        "tools/list" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"tools\":[\
{{\"name\":\"shipcheck_assess_secret\",\"description\":\"Evaluate whether a line contains a real secret or a harmless env-var/placeholder/fallback.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"path\":{{\"type\":\"string\"}},\"line\":{{\"type\":\"string\"}}}},\"required\":[\"path\",\"line\"]}}}},\
{{\"name\":\"shipcheck_analyze_taint\",\"description\":\"Check whether untrusted input flows near a dangerous sink without sanitization.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"path\":{{\"type\":\"string\"}},\"code\":{{\"type\":\"string\"}}}},\"required\":[\"path\",\"code\"]}}}}\
]}}}}"
        )),
        "tools/call" => {
            let tool_name = extract_json_str(trimmed, "name").unwrap_or_default();
            let path = extract_json_str(trimmed, "path").unwrap_or_else(|| "unknown".to_string());
            let text = match tool_name.as_str() {
                "shipcheck_assess_secret" => {
                    let src_line = extract_json_str(trimmed, "line").unwrap_or_default();
                    let s = assess_secret(&path, &src_line);
                    let report = ConfidenceReport::build(&path, &src_line, s.confidence, &s.reason);
                    format!(
                        "is_likely_real={} entropy={:.2} confidence={:.2} ({}) context={} reason={}",
                        s.is_likely_real,
                        s.entropy,
                        report.score,
                        report.label,
                        report.context.as_str(),
                        report.reason
                    )
                }
                "shipcheck_analyze_taint" => {
                    let code = extract_json_str(trimmed, "code").unwrap_or_default();
                    let v = analyze_window("dynamic_sink", &code);
                    let report = ConfidenceReport::build(&path, &code, v.confidence, &v.explanation);
                    format!(
                        "has_source={} has_sanitizer={} confidence={:.2} ({}) context={} reason={}",
                        v.has_source,
                        v.has_sanitizer,
                        report.score,
                        report.label,
                        report.context.as_str(),
                        report.reason
                    )
                }
                other => format!("Unknown ShipCheck MCP tool: {other}"),
            };
            Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}" ,
                json_escape(&text)
            ))
        }
        _ => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":-32601,\"message\":\"Method not found\"}}}}"
        )),
    }
}
