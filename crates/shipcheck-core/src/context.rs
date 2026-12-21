//! Contextual awareness engine for ShipCheck v2.
//! Instead of blindly hiding findings inside tests, factories, or compiled
//! bundles, every location is classified so findings stay visible with
//! calibrated confidence and score weight.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingContext {
    Production,
    Test,
    Fixture,
    Factory,
    Generated,
    VendoredBundle,
    Documentation,
    ConfigFallback,
}

impl FindingContext {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingContext::Production => "production",
            FindingContext::Test => "test",
            FindingContext::Fixture => "fixture",
            FindingContext::Factory => "factory",
            FindingContext::Generated => "generated",
            FindingContext::VendoredBundle => "vendored_bundle",
            FindingContext::Documentation => "documentation",
            FindingContext::ConfigFallback => "config_fallback",
        }
    }

    /// Relative weight used when computing the repository security score.
    /// Production code carries full weight; non-production contexts are still
    /// reported for visibility without flooding production scores.
    pub fn score_weight(&self) -> f64 {
        match self {
            FindingContext::Production => 1.0,
            FindingContext::ConfigFallback => 0.25,
            FindingContext::Factory => 0.20,
            FindingContext::Test => 0.15,
            FindingContext::Fixture => 0.15,
            FindingContext::VendoredBundle => 0.10,
            FindingContext::Generated => 0.10,
            FindingContext::Documentation => 0.05,
        }
    }
}

/// Classifies a repository-relative file path into its semantic context.
pub fn classify_path(path: &str) -> FindingContext {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let padded = format!("/{p}");

    if padded.contains("/docs/")
        || padded.ends_with(".md")
        || padded.ends_with(".mdx")
        || padded.ends_with(".rst")
    {
        return FindingContext::Documentation;
    }

    if padded.contains("/database/factories/")
        || padded.contains("/factories/")
        || padded.ends_with("factory.php")
        || padded.ends_with("factory.py")
        || padded.ends_with("factory.ts")
        || padded.ends_with("factory.js")
    {
        return FindingContext::Factory;
    }

    if padded.contains("/fixtures/")
        || padded.contains("/__fixtures__/")
        || padded.contains("/mocks/")
        || padded.contains("/__mocks__/")
        || padded.contains("/i18n/")
        || padded.contains("/locales/")
    {
        return FindingContext::Fixture;
    }

    if padded.contains("/testing/fakes/")
        || padded.contains("/tests/")
        || padded.contains("/test/")
        || padded.contains("/__tests__/")
        || padded.contains("/spec/")
        || padded.contains("/benches/")
        || padded.ends_with("_test.go")
        || padded.ends_with("_test.rs")
        || padded.ends_with("_test.py")
        || padded.ends_with(".test.ts")
        || padded.ends_with(".test.js")
        || padded.ends_with(".spec.ts")
        || padded.ends_with(".spec.js")
        || padded.ends_with("test.php")
        || padded.ends_with("tests.rs")
    {
        return FindingContext::Test;
    }

    if padded.contains("/src/compiled/")
        || padded.contains("/compiled/")
        || padded.contains("/vendor/")
        || padded.contains("/third_party/")
        || padded.contains("/monaco-editor")
        || padded.contains("/swagger-ui")
        || padded.contains("/min/")
        || padded.ends_with(".min.js")
        || padded.ends_with(".min.css")
        || padded.ends_with(".bundle.js")
        || padded.ends_with(".map")
    {
        return FindingContext::VendoredBundle;
    }

    if padded.contains("/generated/")
        || padded.ends_with(".g.rs")
        || padded.ends_with(".pb.go")
        || padded.ends_with(".generated.ts")
        || padded.ends_with(".lock")
        || padded.ends_with("-lock.yaml")
        || padded.ends_with("-lock.json")
    {
        return FindingContext::Generated;
    }

    FindingContext::Production
}

/// Refines path context using line-level signals (e.g., env fallbacks).
pub fn classify_line(path: &str, line: &str) -> FindingContext {
    let base = classify_path(path);
    if base != FindingContext::Production {
        return base;
    }
    let lower = line.to_ascii_lowercase();
    if is_env_fallback_line(&lower) {
        return FindingContext::ConfigFallback;
    }
    FindingContext::Production
}

pub fn is_env_fallback_line(lower_line: &str) -> bool {
    (lower_line.contains("env(") && lower_line.contains("localhost"))
        || lower_line.contains(":-http://localhost")
        || lower_line.contains(":-postgres://")
        || lower_line.contains(":-postgresql://")
        || lower_line.contains(":-mysql://")
        || (lower_line.contains("${") && lower_line.contains(":-"))
        || lower_line.contains("process.env.") && lower_line.contains("||")
        || lower_line.contains("os.getenv(") && lower_line.contains(",")
}
