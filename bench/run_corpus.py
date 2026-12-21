#!/usr/bin/env python3
import argparse, json, os, re, shutil, subprocess, tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

SUSPECT_FP_PATTERNS = [
    ("error_code_literal", re.compile(r"_(MISSING|INVALID|ERROR|REQUIRED|EMPTY|NOT_FOUND|FAILED)\b")),
    ("validation_check", re.compile(r"\.(starts_with|ends_with|contains)\s*\(|==|!=")),
    ("placeholder_value", re.compile(r"(your_|example|placeholder|changeme|dummy|mock|fake|xxx)", re.I)),
    ("env_lookup", re.compile(r"(env::var|std::env|process\.env|getenv|env\()")),
    ("doc_or_comment", re.compile(r"^\s*(//|#|/\*|\*|<!--)")),
]
TEST_PATH_RE = re.compile(r"(^|/)(tests?|spec|fixtures?|examples?|benches|docs?|__tests__|mocks?)(/|$)", re.I)

def redact(s, max_len=110):
    s = " ".join(str(s or "").strip().split())
    s = re.sub(r"([=:]\s*['\"]?)[A-Za-z0-9_\-/+=]{18,}(['\"]?)", r"\1<REDACTED>\2", s)
    return s[:max_len-3] + "..." if len(s) > max_len else s

def fp_hints(fpath, snippet, msg):
    hints = ["test_or_example_path"] if TEST_PATH_RE.search(fpath or "") else []
    for label, rx in SUSPECT_FP_PATTERNS:
        if rx.search(snippet or "") or (label == "placeholder_value" and rx.search(f"{snippet} {msg}")):
            hints.append(label)
    return hints

def extract(payload):
    if isinstance(payload, list):
        return None, [x for x in payload if isinstance(x, dict)]
    if not isinstance(payload, dict):
        return None, []
    score = next((float(payload[k]) for k in ("score","readiness_score","total_score") if isinstance(payload.get(k),(int,float))), None)
    findings = next(([x for x in payload[k] if isinstance(x,dict)] for k in ("findings","issues","results","alerts") if isinstance(payload.get(k),list)), [])
    return score, findings

def scan(repo, cli_cmd, root, timeout_s):
    dest = root / repo.replace("/", "__")
    res = {"repo": repo, "status": "ok", "score": None, "findings": [], "error": None}
    try:
        c = subprocess.run(["git","clone","--depth","1","--single-branch",f"https://github.com/{repo}.git",str(dest)], capture_output=True, text=True, timeout=timeout_s, env={**os.environ,"GIT_TERMINAL_PROMPT":"0"})
        if c.returncode != 0:
            res["status"], res["error"] = "clone_failed", redact(c.stderr or c.stdout, 160)
            return res
        p = subprocess.run([*cli_cmd, str(dest), "--json"], capture_output=True, text=True, timeout=timeout_s)
        out = (p.stdout or "").strip()
        if not out:
            res["status"], res["error"] = "empty_output", redact(p.stderr, 160)
            return res
        i = out.find("{")
        if i == -1: i = out.find("[")
        if i > 0: out = out[i:]
        res["score"], res["findings"] = extract(json.loads(out))
        return res
    except Exception as e:
        res["status"], res["error"] = "error", redact(str(e), 160)
        return res
    finally:
        shutil.rmtree(dest, ignore_errors=True)

def write_report(results, out_path, json_path):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    ok = [r for r in results if r["status"] == "ok"]
    failed = [r for r in results if r["status"] != "ok"]
    rules, sevs, hcnt = Counter(), Counter(), Counter()
    examples = defaultdict(list)
    total = suspects = 0
    for r in ok:
        for f in r["findings"]:
            total += 1
            rule = str(f.get("rule") or f.get("rule_id") or f.get("id") or f.get("code") or "unknown")
            sev = str(f.get("severity") or f.get("level") or "UNKNOWN").upper()
            fp = str(f.get("file") or f.get("path") or f.get("location") or "")
            ln = f.get("line") or ""
            sn = str(f.get("snippet") or f.get("match") or f.get("evidence") or "")
            msg = str(f.get("message") or f.get("title") or f.get("description") or "")
            rules[rule] += 1; sevs[sev] += 1
            hs = fp_hints(fp, sn, msg)
            if hs:
                suspects += 1
                for h in hs: hcnt[h] += 1
                if len(examples[rule]) < 4:
                    examples[rule].append((r["repo"], f"{fp}:{ln}" if ln else fp, sev, ", ".join(hs), redact(sn or msg)))
    lines = ["# ShipCheck Corpus Benchmark Report", "", f"- **Generated:** `{now}`", f"- **Repos scanned:** `{len(ok)}` ok / `{len(failed)}` failed", f"- **Total findings:** `{total}`", f"- **Probable false positives:** `{suspects}`", "", "## Scores", "", "| Repo | Score | Findings | Status |", "| --- | ---: | ---: | --- |"]
    for r in sorted(results, key=lambda x: (x["score"] is None, x["score"] or 0)):
        sc = f"{r['score']:.0f}/100" if r["score"] is not None else "n/a"
        lines.append(f"| `{r['repo']}` | {sc} | {len(r['findings'])} | {r['status']} |")
    lines += ["", "## Noisiest Rules", ""]
    for rule, cnt in rules.most_common(15):
        lines.append(f"- `{rule}`: {cnt} hits ({len(examples[rule])} suspect samples)")
    lines += ["", "## Probable False-Positive Patterns", ""]
    for rule, samps in sorted(examples.items(), key=lambda kv: -rules[kv[0]]):
        lines.append(f"### `{rule}`")
        for repo, loc, sev, hs, sn in samps:
            lines.append(f"- **`{repo}`** `{loc}` ({sev} — `{hs}`): `{sn}`")
    if failed:
        lines += ["", "## Failed Repos", ""] + [f"- `{r['repo']}` (`{r['status']}`): {r['error']}" for r in failed]
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text("\n".join(lines), encoding="utf-8")
    Path(json_path).write_text(json.dumps({"generated_at": now, "repos_ok": len(ok), "repos_failed": len(failed), "total_findings": total, "probable_false_positives": suspects, "rule_counts": dict(rules.most_common(30)), "severity_counts": dict(sevs), "fp_hint_counts": dict(hcnt)}, indent=2), encoding="utf-8")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="bench/corpus.txt")
    ap.add_argument("--bin", default="")
    ap.add_argument("--out", default="bench/REPORT.md")
    ap.add_argument("--json-out", default="bench/summary.json")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--timeout", type=int, default=120)
    a = ap.parse_args()
    repos = [l.strip() for l in Path(a.corpus).read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith("#")]
    if a.limit: repos = repos[:a.limit]
    cli = [a.bin] if a.bin else ["cargo","run","--quiet","--release","-p","shipcheck-cli","--"]
    results = []
    with tempfile.TemporaryDirectory(prefix="shipcheck_bench_") as td:
        for i, repo in enumerate(repos, 1):
            print(f"[{i}/{len(repos)}] {repo}")
            results.append(scan(repo, cli, Path(td), a.timeout))
    write_report(results, a.out, a.json_out)

if __name__ == "__main__":
    main()
