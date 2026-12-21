//! Confidence calibration & transparent reasoning for ShipCheck v2.

use crate::context::{classify_line, FindingContext};

#[derive(Debug, Clone, PartialEq)]
pub struct ConfidenceReport {
    pub score: f64,
    pub label: &'static str,
    pub context: FindingContext,
    pub reason: String,
}

impl ConfidenceReport {
    pub fn build(path: &str, line: &str, evidence_confidence: f64, evidence_reason: &str) -> Self {
        let context = classify_line(path, line);
        let raw = (evidence_confidence * context.score_weight()).clamp(0.05, 1.0);
        let label = if raw >= 0.75 {
            "high"
        } else if raw >= 0.40 {
            "medium"
        } else {
            "low"
        };
        let reason = format!(
            "[context={}] {} (calibrated confidence={raw:.2})",
            context.as_str(),
            evidence_reason
        );
        Self {
            score: raw,
            label,
            context,
            reason,
        }
    }
}
