use laravel::db;
use laravel::prelude::*;
use serde_json::json;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[laravel::query]
pub struct RepoQuery {
    pub url: String,
}

#[laravel::query]
pub struct CodeQuery {
    pub code: String,
    pub filename: Option<String>,
}

#[laravel::query]
pub struct BadgeQuery {
    pub repo: Option<String>,
    pub score: Option<i64>,
}

fn findings_to_json(findings: &[shipcheck_core::Finding]) -> Vec<serde_json::Value> {
    findings
        .iter()
        .map(|f| {
            let sev = format!("{:?}", f.severity).to_uppercase();
            json!({
                "rule": f.rule,
                "severity": sev,
                "file": f.file,
                "line": f.line,
                "message": f.message,
                "fix": f.auto_fix,
            })
        })
        .collect()
}

async fn save_scan(target: &str, score: u8, files_scanned: usize, findings_count: usize) {
    let score_i = score as i64;
    let files_i = files_scanned as i64;
    let findings_i = findings_count as i64;
    let _ = db::query!(
        "INSERT INTO scans (target, score, files_scanned, findings_count, created_at, updated_at) VALUES ({target}, {score_i}, {files_i}, {findings_i}, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
    )
    .insert()
    .await;
}

pub async fn scan_repo(Query(q): Query<RepoQuery>) -> Json<serde_json::Value> {
    let url = q.url.trim().to_string();
    if !url.starts_with("https://github.com/") {
        return Json(json!({
            "error": "يرجى إدخال رابط GitHub صحيح يبدأ بـ https://github.com/"
        }));
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("shipcheck_{nanos}"));

    let clone = Command::new("git")
        .args(["clone", "--depth", "1", &url])
        .arg(&tmp_dir)
        .output();

    match clone {
        Ok(out) if out.status.success() => {
            let start = Instant::now();
            let scan_res = shipcheck_core::scan_directory(&tmp_dir);
            let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
            let _ = std::fs::remove_dir_all(&tmp_dir);

            match scan_res {
                Ok(report) => {
                    save_scan(&url, report.score, report.files_scanned, report.findings.len()).await;
                    let findings_json = findings_to_json(&report.findings);
                    Json(json!({
                        "target": url,
                        "score": report.score,
                        "files_scanned": report.files_scanned,
                        "duration_ms": (duration_ms * 100.0).round() / 100.0,
                        "findings": findings_json,
                    }))
                }
                Err(e) => Json(json!({ "error": format!("فشل فحص الملفات: {e}") })),
            }
        }
        Ok(out) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            let err = String::from_utf8_lossy(&out.stderr);
            Json(json!({ "error": format!("فشل سحب المستودع: {err}") }))
        }
        Err(e) => Json(json!({ "error": format!("تعذر تشغيل git: {e}") })),
    }
}

pub async fn scan_code(Query(q): Query<CodeQuery>) -> Json<serde_json::Value> {
    let filename = q.filename.unwrap_or_else(|| "snippet.ts".to_string());
    let start = Instant::now();
    let findings = shipcheck_core::scan_content(&filename, &q.code);
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    let mut penalty: i32 = 0;
    for f in &findings {
        let sev = format!("{:?}", f.severity).to_uppercase();
        penalty += match sev.as_str() {
            "CRITICAL" => 25,
            "HIGH" => 15,
            _ => 5,
        };
    }
    let score = (100 - penalty).clamp(0, 100) as u8;

    save_scan(&format!("snippet:{filename}"), score, 1, findings.len()).await;
    let findings_json = findings_to_json(&findings);

    Json(json!({
        "target": filename,
        "score": score,
        "files_scanned": 1,
        "duration_ms": (duration_ms * 100.0).round() / 100.0,
        "findings": findings_json,
    }))
}

pub async fn list_scans() -> Json<serde_json::Value> {
    let rows = db::query!(
        "SELECT id, target, score, files_scanned, findings_count, CAST(created_at AS TEXT) AS created_at FROM scans ORDER BY id DESC LIMIT 10"
    )
    .select()
    .await;

    match rows {
        Ok(list) => {
            let items: Vec<serde_json::Value> = list
                .into_iter()
                .map(|r| {
                    json!({
                        "id": r.try_get::<i64>("id").unwrap_or(0),
                        "target": r.try_get::<String>("target").unwrap_or_default(),
                        "score": r.try_get::<i64>("score").unwrap_or(0),
                        "files_scanned": r.try_get::<i64>("files_scanned").unwrap_or(0),
                        "findings_count": r.try_get::<i64>("findings_count").unwrap_or(0),
                        "created_at": r.try_get::<String>("created_at").unwrap_or_default(),
                    })
                })
                .collect();
            Json(json!({ "scans": items }))
        }
        Err(_) => Json(json!({ "scans": [] })),
    }
}

pub async fn badge(Query(q): Query<BadgeQuery>) -> impl IntoResponse {
    let mut resolved_score = q.score;

    if resolved_score.is_none() {
        if let Some(repo) = q.repo.as_deref() {
            if let Ok(rows) = db::query!(
                "SELECT score FROM scans WHERE target = {repo} ORDER BY id DESC LIMIT 1"
            )
            .select()
            .await
            {
                if let Some(row) = rows.first() {
                    resolved_score = row.try_get::<i64>("score").ok();
                }
            }
        }
    }

    let (label_text, color) = match resolved_score {
        Some(s) if s >= 80 => (format!("{s}/100"), "#10b981"),
        Some(s) if s >= 50 => (format!("{s}/100"), "#f59e0b"),
        Some(s) => (format!("{s}/100"), "#ef4444"),
        None => ("unscanned".to_string(), "#64748b"),
    };

    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="168" height="20" role="img" aria-label="ShipCheck: {label_text}">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="168" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="78" height="20" fill="#1e293b"/>
    <rect x="78" width="90" height="20" fill="{color}"/>
    <rect width="168" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="39" y="14">ShipCheck</text>
    <text x="123" y="14" font-weight="bold">{label_text}</text>
  </g>
</svg>"##
    );

    svg.with_header("content-type", "image/svg+xml")
}
