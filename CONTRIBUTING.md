# Contributing to ShipCheck

Thanks for helping improve ShipCheck!

## Project Layout

- `crates/shipcheck-core`: Pure `std` Rust scanner engine and scoring logic.
- `crates/shipcheck-cli`: Terminal CLI (`--ui`, `--badge`, `--json`, `--md`, `--fail-under`).
- `apps/web`: Laravel Rust + Inertia + React web scanner.

## Running Locally

```bash
# Run all workspace tests
cargo test --workspace

# Scan any directory with the interactive HTML report
cargo run -p shipcheck-cli -- /path/to/project --ui
```

## Adding or Tuning Rules

1. Update rule logic in `crates/shipcheck-core/src/lib.rs`.
2. Add both a **true-positive** and a **false-positive** unit test in `mod tests`.
3. Keep `shipcheck-core` zero-dependency (standard library only).
4. Test against a real-world repo before opening a Pull Request.
