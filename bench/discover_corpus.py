#!/usr/bin/env python3
"""
Dynamically discovers diverse public GitHub repositories across languages,
frameworks, infra tools, and intentionally vulnerable security training apps
using the GitHub Search API (uses GITHUB_TOKEN when available).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

QUERIES = [
    ("rust", "language:rust stars:>2000 pushed:>2024-01-01"),
    ("php_laravel", "laravel language:php stars:>1500"),
    ("typescript_web", "language:typescript stars:>5000 topic:framework"),
    ("javascript_node", "language:javascript stars:>5000 topic:express"),
    ("python_api", "language:python stars:>3000 topic:api"),
    ("go_cloud", "language:go stars:>4000 topic:http"),
    ("java_spring", "language:java stars:>3000 topic:spring-boot"),
    ("ruby_rails", "language:ruby stars:>2000 topic:rails"),
    ("security_tools", "topic:security-scanner stars:>1000"),
    ("training_labs", "topic:vulnerable-app stars:>50"),
]


def gh_search(query: str, per_page: int, page: int, token: str) -> list[str]:
    params = urllib.parse.urlencode(
        {"q": query, "sort": "stars", "order": "desc", "per_page": per_page, "page": page}
    )
    url = f"https://api.github.com/search/repositories?{params}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ShipCheck-Corpus-Benchmark/2.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            out = []
            for item in data.get("items", []):
                # Skip gigantic monorepos (> 400 MB) to stay fast on CI runners
                if item.get("size", 0) > 400_000:
                    continue
                if item.get("archived"):
                    continue
                name = item.get("full_name")
                if name:
                    out.append(name)
            return out
    except urllib.error.HTTPError as e:
        print(f"[warn] GitHub API {e.code} for query '{query}' page {page}", file=sys.stderr)
        return []
    except Exception as e:
        print(f"[warn] Error for query '{query}': {e}", file=sys.stderr)
        return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", default="bench/corpus.txt", help="Seed corpus file to keep")
    ap.add_argument("--out", default="bench/corpus_mega.txt", help="Output discovered corpus path")
    ap.add_argument("--per-query", type=int, default=20, help="Repos per category (max 100)")
    ap.add_argument("--pages", type=int, default=1, help="Search pages per category")
    args = ap.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    seen: set[str] = set()
    lines: list[str] = [
        "# ShipCheck Mega Auto-Discovered Corpus",
        "# Generated automatically by bench/discover_corpus.py",
        "",
    ]

    seed_path = Path(args.seed)
    if seed_path.exists():
        lines.append("# --- Seed / Curated Repos ---")
        for raw in seed_path.read_text(encoding="utf-8").splitlines():
            s = raw.strip()
            if s and not s.startswith("#") and s not in seen:
                seen.add(s)
                lines.append(s)
        lines.append("")

    for label, q in QUERIES:
        lines.append(f"# --- Auto: {label} ---")
        added = 0
        for page in range(1, args.pages + 1):
            repos = gh_search(q, min(args.per_query, 100), page, token)
            for r in repos:
                if r not in seen:
                    seen.add(r)
                    lines.append(r)
                    added += 1
            time.sleep(0.4 if token else 2.0)
        print(f"[{label}] added {added} repos (total={len(seen)})")
        lines.append("")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Saved {len(seen)} unique repos to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())