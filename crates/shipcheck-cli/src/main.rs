use shipcheck_core::context::classify_line;
use shipcheck_core::mcp::handle_mcp_request;
use shipcheck_core::sarif::{render_sarif, SarifResult};
use shipcheck_core::{scan_directory, ScanReport, Severity};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::{self, Command};
use std::time::Instant;

fn severity_str(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
    }
}

fn sarif_level(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "error",
        Severity::High => "warning",
        Severity::Medium => "note",
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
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

fn html_escape(s: &str) -> String {
    let amp = String::from(char::from(38));
    s.replace(char::from(38), &format!("{amp}amp;"))
        .replace(char::from(60), &format!("{amp}lt;"))
        .replace(char::from(62), &format!("{amp}gt;"))
        .replace(char::from(34), &format!("{amp}quot;"))
}

fn render_badge_svg(score: u8) -> String {
    let color = if score >= 80 {
        "#10b981"
    } else if score >= 50 {
        "#f59e0b"
    } else {
        "#ef4444"
    };
    let label = format!("{score}/100");
    let mut s = String::new();
    s.push_str("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"168\" height=\"20\" role=\"img\" aria-label=\"ShipCheck: ");
    s.push_str(&label);
    s.push_str("\">\n");
    s.push_str("  <linearGradient id=\"s\" x2=\"0\" y2=\"100%\">\n");
    s.push_str("    <stop offset=\"0\" stop-color=\"#bbb\" stop-opacity=\".1\"/>\n");
    s.push_str("    <stop offset=\"1\" stop-opacity=\".1\"/>\n");
    s.push_str("  </linearGradient>\n");
    s.push_str("  <clipPath id=\"r\"><rect width=\"168\" height=\"20\" rx=\"3\" fill=\"#fff\"/></clipPath>\n");
    s.push_str("  <g clip-path=\"url(#r)\">\n");
    s.push_str("    <rect width=\"78\" height=\"20\" fill=\"#1e293b\"/>\n");
    s.push_str(&format!("    <rect x=\"78\" width=\"90\" height=\"20\" fill=\"{color}\"/>\n"));
    s.push_str("    <rect width=\"168\" height=\"20\" fill=\"url(#s)\"/>\n");
    s.push_str("  </g>\n");
    s.push_str("  <g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\" font-size=\"11\">\n");
    s.push_str("    <text x=\"39\" y=\"14\">ShipCheck</text>\n");
    s.push_str(&format!("    <text x=\"123\" y=\"14\" font-weight=\"bold\">{label}</text>\n"));
    s.push_str("  </g>\n</svg>\n");
    s
}

fn render_json(target: &str, report: &ScanReport, duration_ms: f64) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"target\": \"{}\",\n", json_escape(target)));
    out.push_str(&format!("  \"score\": {},\n", report.score));
    out.push_str(&format!("  \"files_scanned\": {},\n", report.files_scanned));
    out.push_str(&format!("  \"duration_ms\": {:.2},\n", duration_ms));
    out.push_str("  \"findings\": [\n");
    for (idx, f) in report.findings.iter().enumerate() {
        let comma = if idx + 1 < report.findings.len() { "," } else { "" };
        let ctx = classify_line(&f.file, &f.snippet).as_str();
        out.push_str(&format!(
            "    {{\"rule\":\"{}\",\"severity\":\"{}\",\"context\":\"{}\",\"file\":\"{}\",\"line\":{},\"message\":\"{}\",\"auto_fix\":\"{}\",\"snippet\":\"{}\"}}{}\n",
            json_escape(f.rule),
            severity_str(&f.severity),
            ctx,
            json_escape(&f.file),
            f.line,
            json_escape(&f.message),
            json_escape(&f.auto_fix),
            json_escape(&f.snippet),
            comma
        ));
    }
    out.push_str("  ]\n}");
    out
}

fn render_report_sarif(report: &ScanReport) -> String {
    let results: Vec<SarifResult> = report
        .findings
        .iter()
        .map(|f| {
            let ctx = classify_line(&f.file, &f.snippet).as_str();
            SarifResult {
                rule_id: f.rule.to_string(),
                level: sarif_level(&f.severity).to_string(),
                message: format!("[context={ctx}] {} — Fix: {}", f.message, f.auto_fix),
                uri: f.file.clone(),
                line: f.line,
            }
        })
        .collect();
    render_sarif(env!("CARGO_PKG_VERSION"), &results)
}

fn render_markdown(target: &str, report: &ScanReport, duration_ms: f64) -> String {
    let mut out = format!(
        "# ShipCheck Report\n\n- **Target:** `{target}`\n- **Score:** {}/100\n- **Files Scanned:** {}\n- **Duration:** {:.2} ms\n- **Findings:** {}\n\n",
        report.score,
        report.files_scanned,
        duration_ms,
        report.findings.len()
    );
    if report.findings.is_empty() {
        out.push_str("All clear! No issues detected.\n");
    } else {
        out.push_str("## Findings\n\n");
        for f in &report.findings {
            let ctx = classify_line(&f.file, &f.snippet).as_str();
            out.push_str(&format!(
                "### [{}] `{}` (`{}:{}` — `{}`)\n- **Issue:** {}\n- **Fix:** {}\n\n",
                severity_str(&f.severity),
                f.rule,
                f.file,
                f.line,
                ctx,
                f.message,
                f.auto_fix
            ));
        }
    }
    out
}

fn render_html(target: &str, report: &ScanReport, duration_ms: f64) -> String {
    let score_color = if report.score >= 80 {
        "#10b981"
    } else if report.score >= 50 {
        "#f59e0b"
    } else {
        "#ef4444"
    };
    let mut crit = 0;
    let mut high = 0;
    let mut med = 0;
    let mut grouped: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    for f in &report.findings {
        match f.severity {
            Severity::Critical => crit += 1,
            Severity::High => high += 1,
            Severity::Medium => med += 1,
        }
        grouped.entry(f.file.as_str()).or_default().push(f);
    }

    let mut cards = String::new();
    for (file, items) in &grouped {
        cards.push_str(&format!(
            "<div class=\"file-group\">\n  <div class=\"file-head\"><code>{}</code><span class=\"count\">{} issue{}</span></div>\n",
            html_escape(file),
            items.len(),
            if items.len() == 1 { "" } else { "s" }
        ));
        for f in items {
            let sev = severity_str(&f.severity);
            let ctx = classify_line(&f.file, &f.snippet).as_str();
            let badge_bg = match f.severity {
                Severity::Critical => "rgba(239,68,68,.18);color:#f87171",
                Severity::High => "rgba(245,158,11,.18);color:#fbbf24",
                Severity::Medium => "rgba(148,163,184,.2);color:#cbd5e1",
            };
            let search = html_escape(&format!("{} {} {} {} {}", f.rule, f.file, ctx, f.message, f.auto_fix).to_lowercase());
            cards.push_str(&format!(
                "  <div class=\"item\" data-sev=\"{sev}\" data-text=\"{search}\">\n    <div class=\"row\"><div><span class=\"pill\" style=\"background:{badge_bg}\">{sev}</span> <span class=\"pill\" style=\"background:rgba(56,189,248,.14);color:#7dd3fc\">{ctx}</span> <strong>{}</strong></div><code>line {}</code></div>\n    <p>{}</p>\n    <div class=\"fix\"><b>Auto-Fix:</b> {}</div>\n  </div>\n",
                html_escape(f.rule),
                f.line,
                html_escape(&f.message),
                html_escape(&f.auto_fix)
            ));
        }
        cards.push_str("</div>\n");
    }
    if report.findings.is_empty() {
        cards = "<div class=\"file-group clean\">Project is clean and ready to ship!</div>".to_string();
    }

    let mut h = String::new();
    h.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n");
    h.push_str(&format!("<title>ShipCheck Report - {}</title>\n", html_escape(target)));
    h.push_str("<style>\n");
    h.push_str("body{margin:0;background:#0a0d12;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:24px}\n");
    h.push_str(".wrap{max-width:960px;margin:0 auto}h1{margin:0;color:#10b981;font-size:26px}.sub{color:#94a3b8;font-size:13px;margin:4px 0 20px}\n");
    h.push_str(".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:16px}\n");
    h.push_str(".stat{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:16px}.stat span{display:block;font-size:12px;color:#94a3b8}.stat b{font-size:28px;display:block;margin-top:4px}\n");
    h.push_str(".toolbar{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;align-items:center}\n");
    h.push_str("button{background:#111827;color:#cbd5e1;border:1px solid #1f2937;border-radius:10px;padding:7px 12px;cursor:pointer;font-weight:600;font-size:12px}button.active{background:#10b981;color:#052e16;border-color:#10b981}\n");
    h.push_str("input{flex:1;min-width:200px;background:#0f172a;color:#e2e8f0;border:1px solid #1f2937;border-radius:10px;padding:8px 12px;font-size:13px}\n");
    h.push_str(".file-group{background:#111827;border:1px solid #1f2937;border-radius:14px;margin-bottom:12px;overflow:hidden}\n");
    h.push_str(".file-head{display:flex;justify-content:space-between;align-items:center;gap:12px;background:#0f172a;padding:10px 16px;border-bottom:1px solid #1f2937}\n");
    h.push_str(".count{font-size:11px;color:#94a3b8;background:#1e293b;padding:2px 8px;border-radius:999px}\n");
    h.push_str(".item{padding:14px 16px;border-bottom:1px solid #1f2937}.item:last-child{border-bottom:none}\n");
    h.push_str(".row{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center}\n");
    h.push_str(".pill{padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700}code{color:#cbd5e1;font-size:12px;word-break:break-all}p{margin:8px 0;font-size:14px}\n");
    h.push_str(".fix{background:rgba(16,185,129,.1);border:1px solid rgba(16,185,129,.3);color:#34d399;border-radius:10px;padding:8px 12px;font-size:12px}.clean{text-align:center;color:#34d399;font-weight:600;padding:28px}\n");
    h.push_str("</style></head><body><div class=\"wrap\">\n");
    h.push_str(&format!("<h1>ShipCheck Report</h1><div class=\"sub\">Target: <code>{}</code></div>\n", html_escape(target)));
    h.push_str(&format!("<div class=\"grid\"><div class=\"stat\"><span>Readiness Score</span><b style=\"color:{score_color}\">{}/100</b></div>", report.score));
    h.push_str(&format!("<div class=\"stat\"><span>Files Scanned</span><b>{}</b></div>", report.files_scanned));
    h.push_str(&format!("<div class=\"stat\"><span>Duration</span><b style=\"color:#22d3ee\">{duration_ms:.2} ms</b></div>"));
    h.push_str(&format!("<div class=\"stat\"><span>Findings</span><b>{}</b></div></div>\n", report.findings.len()));
    h.push_str(&format!("<div class=\"toolbar\"><button class=\"active\" onclick=\"setSev('ALL',this)\">ALL ({})</button>", report.findings.len()));
    h.push_str(&format!("<button onclick=\"setSev('CRITICAL',this)\">CRITICAL ({crit})</button>"));
    h.push_str(&format!("<button onclick=\"setSev('HIGH',this)\">HIGH ({high})</button>"));
    h.push_str(&format!("<button onclick=\"setSev('MEDIUM',this)\">MEDIUM ({med})</button>"));
    h.push_str("<input id=\"q\" placeholder=\"Search file, rule, context, or message...\" oninput=\"apply()\"></div>\n");
    h.push_str(&format!("<div id=\"list\">{cards}</div></div>\n"));
    h.push_str("<script>let sev='ALL';function setSev(s,b){sev=s;document.querySelectorAll('button').forEach(x=>x.classList.remove('active'));b.classList.add('active');apply();}function apply(){const q=document.getElementById('q').value.toLowerCase();document.querySelectorAll('.file-group').forEach(g=>{let vis=0;g.querySelectorAll('.item').forEach(e=>{const ok=(sev==='ALL'||e.dataset.sev===sev)&&(!q||e.dataset.text.includes(q));e.style.display=ok?'block':'none';if(ok)vis++;});if(g.querySelectorAll('.item').length){g.style.display=vis?'block':'none';}});}</script></body></html>\n");
    h
}

fn run_mcp_stdio() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if let Some(resp) = handle_mcp_request(&line) {
            if writeln!(stdout, "{resp}").is_err() || stdout.flush().is_err() {
                break;
            }
        }
    }
}

fn open_in_browser(path: &Path) {
    let p = path.to_string_lossy().to_string();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(&p).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(&p).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", &p]).spawn();
}

fn print_help() {
    println!("ShipCheck CLI - Fast context-aware pre-deployment security scanner");
    println!();
    println!("USAGE:");
    println!("  shipcheck [PATH] [OPTIONS]");
    println!("  shipcheck mcp");
    println!();
    println!("OPTIONS:");
    println!("  --ui [FILE]          Generate interactive HTML report and open in browser");
    println!("  --badge <FILE.svg>   Generate SVG readiness badge");
    println!("  --json               Output report as JSON (with context classification)");
    println!("  --sarif              Output report as SARIF 2.1.0 (for GitHub Security tab)");
    println!("  --md                 Output report as Markdown");
    println!("  --fail-under <SCORE> Exit with code 1 if score is below SCORE");
    println!("  -h, --help           Show this help message");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.first().map(|s| s.as_str()) == Some("mcp") {
        run_mcp_stdio();
        return;
    }

    let mut target = ".".to_string();
    let mut badge_path: Option<String> = None;
    let mut ui_path: Option<String> = None;
    let mut out_json = false;
    let mut out_sarif = false;
    let mut out_md = false;
    let mut fail_under: Option<u8> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "--json" => out_json = true,
            "--sarif" => out_sarif = true,
            "--md" => out_md = true,
            "--badge" => {
                i += 1;
                if i < args.len() {
                    badge_path = Some(args[i].clone());
                } else {
                    eprintln!("Error: --badge requires a file path (e.g. --badge badge.svg)");
                    process::exit(2);
                }
            }
            "--ui" => {
                if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    ui_path = Some(args[i].clone());
                } else {
                    ui_path = Some("shipcheck-report.html".to_string());
                }
            }
            "--fail-under" => {
                i += 1;
                if i < args.len() {
                    fail_under = args[i].parse::<u8>().ok();
                } else {
                    eprintln!("Error: --fail-under requires a number 0-100");
                    process::exit(2);
                }
            }
            other if !other.starts_with('-') => target = other.to_string(),
            unknown => {
                eprintln!("Unknown option: {unknown}\nRun `shipcheck --help` for usage.");
                process::exit(2);
            }
        }
        i += 1;
    }

    let start = Instant::now();
    let report = match scan_directory(Path::new(&target)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Scan failed: {e}");
            process::exit(1);
        }
    };
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    if let Some(ref bp) = badge_path {
        let svg = render_badge_svg(report.score);
        if let Err(e) = fs::write(bp, svg) {
            eprintln!("Failed to write badge to {bp}: {e}");
            process::exit(1);
        }
        println!("Badge saved to {bp} ({}/100)", report.score);
    }

    if let Some(ref up) = ui_path {
        let html = render_html(&target, &report, duration_ms);
        let path = Path::new(up);
        if let Err(e) = fs::write(path, html) {
            eprintln!("Failed to write HTML report to {up}: {e}");
            process::exit(1);
        }
        println!("Interactive report saved to {up}");
        open_in_browser(path);
    }

    if out_sarif {
        println!("{}", render_report_sarif(&report));
    } else if out_json {
        println!("{}", render_json(&target, &report, duration_ms));
    } else if out_md {
        println!("{}", render_markdown(&target, &report, duration_ms));
    } else if badge_path.is_none() || ui_path.is_none() {
        println!("=== ShipCheck Report ===");
        println!("Target: {target}");
        println!("Files scanned: {} in {:.2}ms", report.files_scanned, duration_ms);
        println!("Ship Readiness Score: {}/100", report.score);
        println!("Findings: {}", report.findings.len());
        for f in &report.findings {
            let ctx = classify_line(&f.file, &f.snippet).as_str();
            println!("\n[{}] [{}] {} ({}:{})", severity_str(&f.severity), ctx, f.rule, f.file, f.line);
            println!("  Issue: {}", f.message);
            println!("  Fix:   {}", f.auto_fix);
        }
    }

    if let Some(min_score) = fail_under {
        if report.score < min_score {
            eprintln!("ShipCheck failed: score {}/100 is below --fail-under {min_score}", report.score);
            process::exit(1);
        }
    }
}