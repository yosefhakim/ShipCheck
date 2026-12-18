import { useEffect, useState } from 'react';
import { LANGUAGES, Lang, TRANSLATIONS } from '../i18n';

interface Finding {
  rule: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | string;
  file: string;
  line: number;
  message: string;
  fix: string;
}

interface ScanResult {
  target: string;
  score: number;
  files_scanned: number;
  duration_ms: number;
  findings: Finding[];
  error?: string;
}

interface ScanHistoryItem {
  id: number;
  target: string;
  score: number;
  files_scanned: number;
  findings_count: number;
  created_at: string;
}

export default function Welcome() {
  const [lang, setLang] = useState<Lang>(() => {
    if (typeof window !== 'undefined') {
      const saved = localStorage.getItem('shipcheck_lang') as Lang | null;
      if (saved && TRANSLATIONS[saved]) return saved;
    }
    return 'ar';
  });

  const [page, setPage] = useState<'scanner' | 'docs'>('scanner');
  const [mode, setMode] = useState<'repo' | 'code'>('repo');
  const [repoUrl, setRepoUrl] = useState('');
  const [codeInput, setCodeInput] = useState('');
  const [filename, setFilename] = useState('app.ts');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM'>('ALL');
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [copiedBadge, setCopiedBadge] = useState(false);

  const t = TRANSLATIONS[lang];
  const dir = LANGUAGES.find((l) => l.code === lang)?.dir ?? 'ltr';

  const changeLang = (next: Lang) => {
    setLang(next);
    if (typeof window !== 'undefined') {
      localStorage.setItem('shipcheck_lang', next);
    }
  };

  const loadHistory = async () => {
    try {
      const res = await fetch('/api/scans');
      const data = await res.json();
      if (Array.isArray(data.scans)) setHistory(data.scans);
    } catch {}
  };

  useEffect(() => {
    loadHistory();
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      const raw = params.get('repo') || params.get('url');
      if (raw && raw.trim()) {
        const clean = raw.trim().startsWith('http')
          ? raw.trim()
          : `https://github.com/${raw.trim().replace(/^\/+/, '')}`;
        setMode('repo');
        setRepoUrl(clean);
        runScan(clean);
      }
    }
  }, []);

  const runScan = async (overrideRepo?: string) => {
    setLoading(true);
    setError(null);
    setSeverityFilter('ALL');
    setPage('scanner');
    try {
      const targetRepo = overrideRepo ?? repoUrl;
      const endpoint =
        mode === 'repo' || overrideRepo
          ? `/api/scan-repo?url=${encodeURIComponent(targetRepo)}`
          : `/api/scan-code?code=${encodeURIComponent(codeInput)}&filename=${encodeURIComponent(filename)}`;

      const res = await fetch(endpoint);
      const data: ScanResult = await res.json();
      if (data.error) {
        setError(data.error);
        setResult(null);
      } else {
        setResult(data);
        loadHistory();
      }
    } catch {
      setError(t.connError);
    } finally {
      setLoading(false);
    }
  };

  const downloadReport = (format: 'md' | 'json') => {
    if (!result) return;
    let content = '';
    let mime = 'application/json';
    if (format === 'json') {
      content = JSON.stringify(result, null, 2);
    } else {
      mime = 'text/markdown';
      const lines = [
        `# ShipCheck Report`,
        `- **Target:** ${result.target}`,
        `- **Score:** ${result.score}/100`,
        `- **Files Scanned:** ${result.files_scanned}`,
        `- **Duration:** ${result.duration_ms} ms`,
        `- **Total Findings:** ${result.findings.length}`,
        ``,
        `## Findings`,
        ...result.findings.map(
          (f) => `### [${f.severity}] ${f.rule} (${f.file}:${f.line})\n- **Issue:** ${f.message}\n- **Fix:** ${f.fix}\n`
        ),
      ];
      content = lines.join('\n');
    }
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `shipcheck-report.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const findings = result?.findings ?? [];
  const counts = {
    ALL: findings.length,
    CRITICAL: findings.filter((f) => f.severity === 'CRITICAL').length,
    HIGH: findings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
  };
  const filteredFindings =
    severityFilter === 'ALL' ? findings : findings.filter((f) => f.severity === severityFilter);

  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const badgeUrl = result?.target.startsWith('https://github.com/')
    ? `${origin}/badge?repo=${encodeURIComponent(result.target)}`
    : result
      ? `${origin}/badge?score=${result.score}`
      : '';
  const reportUrl = result?.target.startsWith('https://github.com/')
    ? `${origin}/?repo=${encodeURIComponent(result.target)}`
    : origin;
  const badgeMarkdown = badgeUrl ? `[[${badgeUrl}]](${reportUrl})` : '';

  return (
    <div dir={dir} className="min-h-screen bg-[#0a0d12] text-slate-100 p-6 font-sans">
      <div className="max-w-5xl mx-auto space-y-6">
        {/* Top Header & Navigation */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <div className="flex items-center gap-3">
              <h1 className="text-2xl font-bold text-emerald-400">ShipCheck</h1>
              <span className="text-xs px-2.5 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-700">
                Rust + Laravel Rust
              </span>
            </div>
            <p className="text-sm text-slate-400 mt-1">{t.tagline}</p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <nav className="flex bg-slate-900 p-1 rounded-xl border border-slate-800">
              <button
                onClick={() => setPage('scanner')}
                className={`px-4 py-1.5 rounded-lg text-sm font-medium transition ${
                  page === 'scanner' ? 'bg-emerald-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                {t.navScanner}
              </button>
              <button
                onClick={() => setPage('docs')}
                className={`px-4 py-1.5 rounded-lg text-sm font-medium transition ${
                  page === 'docs' ? 'bg-emerald-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                {t.navDocs}
              </button>
            </nav>

            <select
              value={lang}
              onChange={(e) => changeLang(e.target.value as Lang)}
              className="bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs font-medium text-slate-200 focus:outline-none focus:border-emerald-500"
            >
              {LANGUAGES.map((l) => (
                <option key={l.code} value={l.code}>
                  {l.label}
                </option>
              ))}
            </select>
          </div>
        </header>

        {page === 'docs' ? (
          <main className="space-y-4">
            <div className="bg-gradient-to-br from-emerald-950/30 to-slate-900 border border-emerald-800/50 rounded-2xl p-6 space-y-2">
              <h2 className="text-xl font-bold text-emerald-400">{t.docsHeroTitle}</h2>
              <p className="text-sm text-slate-300 leading-relaxed">{t.docsHeroDesc}</p>
            </div>

            <div className="grid md:grid-cols-2 gap-4">
              <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-2">
                <h3 className="text-base font-bold text-cyan-400">{t.docsRulesTitle}</h3>
                <p className="text-sm text-slate-300 leading-relaxed">{t.docsRulesDesc}</p>
              </div>
              <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-2">
                <h3 className="text-base font-bold text-emerald-400">{t.docsScoringTitle}</h3>
                <p className="text-sm text-slate-300 leading-relaxed">{t.docsScoringDesc}</p>
              </div>
            </div>

            <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-3">
              <h3 className="text-base font-bold text-amber-400">{t.docsBadgeTitle}</h3>
              <p className="text-sm text-slate-300 leading-relaxed">{t.docsBadgeDesc}</p>
              <ol className="list-decimal list-inside text-xs text-slate-300 space-y-1">
                {t.docsBadgeSteps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
              <div dir="ltr" className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-xs text-emerald-300 overflow-x-auto">
                {`[[${origin}/badge?repo=https://github.com/user/repo]](${origin}/?repo=https://github.com/user/repo)`}
              </div>
              <p className="text-xs text-slate-400">{t.docsBadgeNote}</p>
            </div>

            <div className="grid md:grid-cols-2 gap-4">
              <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-3">
                <h3 className="text-base font-bold text-slate-100">{t.docsCliTitle}</h3>
                <p className="text-sm text-slate-300 leading-relaxed">{t.docsCliDesc}</p>
                <div dir="ltr" className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-xs text-slate-300">
                  cargo run -p shipcheck-cli -- .
                </div>
              </div>
              <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-2">
                <h3 className="text-base font-bold text-slate-100">{t.docsExportTitle}</h3>
                <p className="text-sm text-slate-300 leading-relaxed">{t.docsExportDesc}</p>
              </div>
            </div>
          </main>
        ) : (
          <>
            {/* Scanner Mode Switch */}
            <section className="bg-slate-900/60 border border-slate-800 rounded-2xl p-4 space-y-3">
              <div className="flex gap-2">
                <button
                  onClick={() => setMode('repo')}
                  className={`px-3 py-1 rounded-lg text-xs font-semibold transition ${
                    mode === 'repo' ? 'bg-slate-800 text-emerald-400 border border-emerald-500/40' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {t.tabRepo}
                </button>
                <button
                  onClick={() => setMode('code')}
                  className={`px-3 py-1 rounded-lg text-xs font-semibold transition ${
                    mode === 'code' ? 'bg-slate-800 text-emerald-400 border border-emerald-500/40' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {t.tabCode}
                </button>
              </div>

              {mode === 'repo' ? (
                <div className="flex flex-wrap gap-3">
                  <input
                    dir="ltr"
                    value={repoUrl}
                    onChange={(e) => setRepoUrl(e.target.value)}
                    placeholder={t.repoPlaceholder}
                    className="flex-1 min-w-[220px] bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-sm text-slate-200 focus:outline-none focus:border-emerald-500"
                  />
                  <button
                    onClick={() => runScan()}
                    disabled={loading}
                    className="px-6 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold disabled:opacity-50 shrink-0"
                  >
                    {loading ? t.scanning : t.scanRepoBtn}
                  </button>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex gap-3">
                    <input
                      dir="ltr"
                      value={filename}
                      onChange={(e) => setFilename(e.target.value)}
                      placeholder="app.ts"
                      className="w-48 bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-sm text-slate-200"
                    />
                    <button
                      onClick={() => runScan()}
                      disabled={loading}
                      className="px-6 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold disabled:opacity-50"
                    >
                      {loading ? t.scanning : t.scanCodeBtn}
                    </button>
                  </div>
                  <textarea
                    dir="ltr"
                    rows={6}
                    value={codeInput}
                    onChange={(e) => setCodeInput(e.target.value)}
                    placeholder={t.codePlaceholder}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm font-mono text-slate-200"
                  />
                </div>
              )}
              {error && <p className="text-red-400 text-sm">{error}</p>}
            </section>

            {result && (
              <section className="space-y-4">
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div
                    className={`rounded-2xl p-4 border ${
                      result.score >= 80
                        ? 'bg-emerald-950/30 border-emerald-800'
                        : result.score >= 50
                          ? 'bg-amber-950/30 border-amber-800'
                          : 'bg-red-950/30 border-red-800'
                    }`}
                  >
                    <div className="text-xs text-slate-400">{t.scoreLabel}</div>
                    <div
                      className={`text-3xl font-black mt-1 ${
                        result.score >= 80
                          ? 'text-emerald-400'
                          : result.score >= 50
                            ? 'text-amber-400'
                            : 'text-red-400'
                      }`}
                    >
                      {result.score}/100
                    </div>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-4">
                    <div className="text-xs text-slate-400">{t.filesLabel}</div>
                    <div className="text-3xl font-black mt-1">{result.files_scanned}</div>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-4">
                    <div className="text-xs text-slate-400">{t.speedLabel}</div>
                    <div className="text-3xl font-black mt-1 text-cyan-400">{result.duration_ms} ms</div>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-4">
                    <div className="text-xs text-slate-400">{t.findingsLabel}</div>
                    <div className="text-3xl font-black mt-1">{result.findings.length}</div>
                  </div>
                </div>

                {badgeUrl && (
                  <div className="bg-slate-900/60 border border-slate-800 rounded-2xl px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <span className="text-sm text-slate-300 font-medium">{t.badgeTitle}</span>
                      <img src={badgeUrl} alt="ShipCheck Badge" className="h-5" />
                      <button
                        onClick={() => setPage('docs')}
                        className="text-xs text-cyan-400 hover:underline"
                      >
                        ({t.badgeHint})
                      </button>
                    </div>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(badgeMarkdown);
                        setCopiedBadge(true);
                        setTimeout(() => setCopiedBadge(false), 2000);
                      }}
                      className="px-4 py-1.5 text-xs rounded-xl bg-slate-800 hover:bg-slate-700 text-emerald-400 font-semibold border border-slate-700"
                    >
                      {copiedBadge ? t.badgeCopied : t.badgeCopy}
                    </button>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap gap-2">
                    {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'] as const).map((sev) => (
                      <button
                        key={sev}
                        onClick={() => setSeverityFilter(sev)}
                        className={`px-3 py-1.5 rounded-xl text-xs font-bold border transition ${
                          severityFilter === sev
                            ? 'bg-emerald-500 text-slate-950 border-emerald-500'
                            : 'bg-slate-900 text-slate-300 border-slate-800 hover:border-slate-700'
                        }`}
                      >
                        {sev} ({counts[sev]})
                      </button>
                    ))}
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={() => downloadReport('md')}
                      className="px-3 py-1.5 rounded-xl text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                    >
                      {t.downloadMd}
                    </button>
                    <button
                      onClick={() => downloadReport('json')}
                      className="px-3 py-1.5 rounded-xl text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                    >
                      {t.downloadJson}
                    </button>
                  </div>
                </div>

                {filteredFindings.length === 0 ? (
                  <div className="bg-emerald-950/20 border border-emerald-800/60 rounded-2xl p-5 text-center text-emerald-400 font-medium">
                    {t.cleanMsg}
                  </div>
                ) : (
                  <div className="space-y-3">
                    {filteredFindings.map((f, idx) => (
                      <div key={idx} className="bg-slate-900/70 border border-slate-800 rounded-2xl p-4 space-y-2">
                        <div className="flex items-center justify-between gap-3">
                          <div className="flex items-center gap-2">
                            <span
                              className={`text-xs font-bold px-2 py-0.5 rounded ${
                                f.severity === 'CRITICAL'
                                  ? 'bg-red-500/20 text-red-400'
                                  : f.severity === 'HIGH'
                                    ? 'bg-amber-500/20 text-amber-400'
                                    : 'bg-slate-700 text-slate-300'
                              }`}
                            >
                              {f.severity}
                            </span>
                            <span className="text-sm font-bold text-cyan-400">{f.rule}</span>
                          </div>
                          <span dir="ltr" className="text-xs font-mono text-slate-400">
                            {f.file}:{f.line}
                          </span>
                        </div>
                        <p className="text-sm text-slate-200">{f.message}</p>
                        <div className="bg-emerald-950/20 border border-emerald-900/50 rounded-xl px-3 py-2 text-xs text-emerald-400">
                          <span className="font-bold">{t.autoFixLabel} </span>
                          <span>{f.fix}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}

            {history.length > 0 && (
              <section className="bg-slate-900/40 border border-slate-800 rounded-2xl p-4 space-y-3">
                <h2 className="text-sm font-bold text-slate-300">{t.historyTitle}</h2>
                <div className="divide-y divide-slate-800/70">
                  {history.map((item) => (
                    <div key={item.id} className="py-2.5 flex flex-wrap items-center justify-between gap-3 text-sm">
                      <div className="flex items-center gap-3 min-w-0">
                        <span
                          className={`px-2 py-0.5 rounded text-xs font-bold ${
                            item.score >= 80
                              ? 'bg-emerald-500/20 text-emerald-400'
                              : item.score >= 50
                                ? 'bg-amber-500/20 text-amber-400'
                                : 'bg-red-500/20 text-red-400'
                          }`}
                        >
                          {item.score}/100
                        </span>
                        <span dir="ltr" className="font-mono text-xs text-slate-300 truncate max-w-md">
                          {item.target}
                        </span>
                      </div>
                      <div className="flex items-center gap-4 text-xs text-slate-400">
                        <span>{item.files_scanned} {t.filesWord}</span>
                        <span>{item.findings_count} {t.issuesWord}</span>
                        {item.target.startsWith('https://github.com/') && (
                          <button
                            onClick={() => {
                              setMode('repo');
                              setRepoUrl(item.target);
                              runScan(item.target);
                            }}
                            className="text-emerald-400 hover:underline font-medium"
                          >
                            {t.rescan}
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}
          </>
        )}
      </div>
    </div>
  );
}
