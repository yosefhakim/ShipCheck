# shipcheck-cli

Fast, zero-dependency CLI for catching exposed API secrets, hardcoded localhost URLs, XSS/eval() risks, wildcard CORS, SQL injection, debug mode, and Rust .unwrap() panics before deployment.

## Install & Run

    cargo install shipcheck-cli
    shipcheck .
    shipcheck . --ui
    shipcheck . --badge badge.svg
    shipcheck . --fail-under 80
