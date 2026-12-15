# shipcheck-core

Fast, zero-dependency static security & pre-deployment readiness scanner built in Rust. Catches exposed API secrets, hardcoded localhost URLs, XSS/eval() sinks, wildcard CORS, SQL injection risks, debug mode in production, .unwrap() panics, and committed .env files.

## Usage

    let report = shipcheck_core::scan_directory(".").expect("scan failed");
    println!("Score: {}/100 ({} findings)", report.score, report.findings.len());
