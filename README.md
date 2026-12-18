<div align="center">

# ShipCheck

**Fast, zero-dependency pre-deployment security & readiness scanner built in Rust.**
Catch exposed API secrets, hardcoded `localhost` URLs, XSS/`eval()`, SQL injection, and `.unwrap()` panics before shipping AI-generated & Vibe-Coded apps.

<p>
  <a href="https://jox.prod.page/?repo=https://github.com/yosefhakim/ShipCheck">
    <img src="./badge.svg" alt="ShipCheck Score" />
  </a>
  <a href="https://crates.io/crates/shipcheck-core">
    <img src="https://img.shields.io/crates/v/shipcheck-core.svg" alt="crates.io" />
  </a>
  <a href="https://github.com/yosefhakim/ShipCheck">
    <img src="https://img.shields.io/badge/Rust-Laravel%20Rust-10b981.svg" alt="Rust + Laravel Rust" />
  </a>
  <a href="https://github.com/yosefhakim/ShipCheck">
    <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" />
  </a>
</p>

[Live Web Demo](https://jox.prod.page) · [Rust Crate](https://crates.io/crates/shipcheck-core) · [CLI Usage](#cli-usage) · [GitHub Action](#github-action-badge-247)

</div>

---

## Why ShipCheck?

Modern AI-assisted ("Vibe-Coded") apps ship fast—but often leak production secrets, leave `localhost` URLs behind, or introduce subtle security issues. **ShipCheck** scans hundreds of files in milliseconds, scores your repo from **0 to 100**, and gives an actionable **Auto-Fix** for every finding.

## Features

| Feature | Description |
| :--- | :--- |
| **Zero-Dependency Core** | Pure `std` Rust scanner (`shipcheck-core`)—tiny, portable, and blazing fast |
| **8 Security & Reliability Rules** | Detects secrets, `localhost`, XSS/`eval()`, wildcard CORS, SQL injection, debug mode, `.unwrap()`, and committed `.env` files |
| **Smart False-Positive Suppression** | Skips comments, test files, `#[cfg(test)]` blocks, docs strings, and detector patterns |
| **Interactive HTML Report (`--ui`)** | Opens a self-contained dark report in your browser with live filters & search—no server needed |
| **Static SVG Badge (`--badge`)** | Generates an always-on badge directly in your repo via GitHub Actions |
| **8-Language Web App** | Arabic, English, Spanish, Portuguese, French, Chinese, German, and Japanese with auto `RTL/LTR` |

## CLI Usage

Run directly from source (or after publishing `shipcheck-cli` via `cargo install shipcheck-cli`):

```bash
# Scan current project in the terminal
cargo run -p shipcheck-cli -- .

# Open interactive HTML report in your browser
cargo run -p shipcheck-cli -- . --ui

# Generate a live SVG badge
cargo run -p shipcheck-cli -- . --badge badge.svg

# Export as JSON or Markdown
cargo run -p shipcheck-cli -- . --json > report.json
cargo run -p shipcheck-cli -- . --md > report.md

# Enforce a minimum score in CI/CD (exits with code 1 if below 80)
cargo run -p shipcheck-cli -- . --fail-under 80
```

## Library Usage (`shipcheck-core`)

```bash
cargo add shipcheck-core
```

```rust
use std::path::Path;

let report = shipcheck_core::scan_directory(Path::new(".")).expect("scan failed");
println!("Score: {}/100 ({} findings)", report.score, report.findings.len());
```

## GitHub Action Badge (24/7)

Because free hosting services sleep when idle, the most reliable way to keep a live badge on **any** GitHub repository is generating `badge.svg` directly inside your repo on every push:

```yaml
name: ShipCheck Badge
on: [push, pull_request]
permissions:
  contents: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo run --release -p shipcheck-cli -- . --badge badge.svg
      - run: |
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git add badge.svg
          git diff --cached --quiet || git commit -m "chore: update ShipCheck badge [skip ci]"
          git push
```

## Project Structure

```text
ShipCheck/
├── crates/
│   ├── shipcheck-core/   # Zero-dependency Rust static scanner (crates.io)
│   └── shipcheck-cli/    # Terminal CLI, --ui HTML report & --badge generator
├── apps/
│   └── web/              # Laravel Rust + Inertia React (8 languages) + SQLite
├── .github/workflows/    # Auto-updating 24/7 badge workflow
├── Dockerfile            # Multi-stage production container build
└── badge.svg             # Live generated readiness badge
```

## Live Demo

Try scanning any public GitHub repo or pasting code snippets directly at **[jox.prod.page](https://jox.prod.page)**.
