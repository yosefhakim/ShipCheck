use shipcheck_core::{scan_directory, Severity};
use std::env;
use std::path::Path;
use std::time::Instant;

fn main() {
    let target = env::args().nth(1).unwrap_or_else(|| ".".to_string());
    let start = Instant::now();

    match scan_directory(Path::new(&target)) {
        Ok(report) => {
            println!("=== ShipCheck Report ===");
            println!("Target: {}", target);
            println!("Files scanned: {} in {:?}", report.files_scanned, start.elapsed());
            println!("Ship Readiness Score: {}/100", report.score);
            println!("Findings: {}\n", report.findings.len());

            for f in report.findings {
                let sev = match f.severity {
                    Severity::Critical => "CRITICAL",
                    Severity::High => "HIGH",
                    Severity::Medium => "MEDIUM",
                };
                println!("[{}] {} ({}:{})", sev, f.rule, f.file, f.line);
                println!("  Issue: {}", f.message);
                println!("  Fix:   {}\n", f.auto_fix);
            }
        }
        Err(e) => eprintln!("Failed to scan {}: {}", target, e),
    }
}
