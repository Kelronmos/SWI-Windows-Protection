import { useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Database,
  Download,
  FileCode2,
  FolderOpen,
  GitBranch,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react';
import {
  buildPublicHtmlOnlyZip,
  buildVerifiedHostingerStarterZip,
  getHostingerStarterFiles,
  HOSTINGER_PACKAGE_FILENAME,
  HOSTINGER_PACKAGE_VERSION,
  HOSTINGER_PUBLIC_HTML_FILENAME,
  verifyHostingerStarterInvariants,
  type HostingerStarterFile,
} from '@/src/data/hostingerStarterBundle';
import { triggerBlobDownload } from '@/src/engine/crypto';

const GROUP_LABELS: Record<HostingerStarterFile['group'], string> = {
  root: 'Package Root',
  public_html: 'public_html/ (Web Entry)',
  private: 'private/ (Above Webroot)',
  database: 'database/ (JOE & ALITA SQL)',
  scripts: 'scripts/ (.sh / .bat / .cmd)',
  'windows-agent-optional': 'windows-agent-optional/',
  docs: 'docs/ (Guides & Boundaries)',
};

export function HostingerStarterPanel() {
  const files = useMemo(() => getHostingerStarterFiles(), []);
  const [selectedPath, setSelectedPath] = useState<string>(files[0]?.path ?? '');
  const [verifyResult, setVerifyResult] = useState<ReturnType<typeof verifyHostingerStarterInvariants> | null>(null);
  const [building, setBuilding] = useState(false);
  const [buildSummary, setBuildSummary] = useState<{
    filename: string;
    fileCount: number;
    totalBytes: number;
    digest: string;
  } | null>(null);
  const [buildError, setBuildError] = useState<string | null>(null);
  const [repoChoice, setRepoChoice] = useState<'UNCONFIRMED' | 'SWI_V2' | 'CUSTOM'>('UNCONFIRMED');
  const [customRepo, setCustomRepo] = useState('REPOSITORY-NAME');
  const [copiedGh, setCopiedGh] = useState(false);

  const sanitizedCustom = customRepo.trim().replace(/[^A-Za-z0-9._-]/g, '') || 'REPOSITORY-NAME';
  const targetRepo =
    repoChoice === 'SWI_V2' ? 'SWI-V2-Modules-11-22' : sanitizedCustom;
  const ghCommands = [
    'gh auth status',
    `gh repo clone Kelronmos/${targetRepo}`,
    `cd ${targetRepo}`,
    'git status',
  ].join('\n');

  const handleCopyGh = async () => {
    try {
      await navigator.clipboard.writeText(ghCommands);
      setCopiedGh(true);
      window.setTimeout(() => setCopiedGh(false), 1600);
    } catch {
      setCopiedGh(false);
    }
  };

  const selectedFile = files.find((f) => f.path === selectedPath) ?? files[0];

  const grouped = useMemo(() => {
    const map = new Map<HostingerStarterFile['group'], HostingerStarterFile[]>();
    for (const file of files) {
      const list = map.get(file.group) ?? [];
      list.push(file);
      map.set(file.group, list);
    }
    return Array.from(map.entries());
  }, [files]);

  const handleVerify = () => {
    setVerifyResult(verifyHostingerStarterInvariants());
    setBuildError(null);
  };

  const handleBuildAndDownload = async (mode: 'full' | 'public_html') => {
    setBuilding(true);
    setBuildError(null);
    try {
      const invariants = verifyHostingerStarterInvariants();
      setVerifyResult(invariants);
      if (!invariants.valid) {
        setBuildError('Package invariant verification failed. Refusing to generate ZIP.');
        return;
      }
      const pkg =
        mode === 'public_html'
          ? await buildPublicHtmlOnlyZip()
          : await buildVerifiedHostingerStarterZip();
      setBuildSummary({
        filename: pkg.filename,
        fileCount: pkg.fileCount,
        totalBytes: pkg.totalBytes,
        digest: pkg.packageDigestSha256,
      });
      triggerBlobDownload(pkg.zipBlob, pkg.filename);
    } catch {
      setBuildError('Failed to build or hash the Hostinger ZIP package in this browser.');
    } finally {
      setBuilding(false);
    }
  };

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <FolderOpen className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Hostinger-Ready SWI Starter Package (v{HOSTINGER_PACKAGE_VERSION})
            </h2>
          </div>
          <p className="mt-1 max-w-2xl text-xs text-slate-600 dark:text-slate-400">
            Real downloadable ZIP bundle with separate JOE and ALITA MySQL schemas, private configuration outside{' '}
            <code className="font-mono">public_html/</code>, cross-platform build/verify scripts (<code>.sh</code>,{' '}
            <code>.bat</code>, <code>.cmd</code>), an optional detection-only Windows script, and live SHA-256 checksums.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={handleVerify}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            Verify Security Gates
          </button>
          <button
            type="button"
            onClick={() => void handleBuildAndDownload('public_html')}
            disabled={building}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#0F4C81] bg-white px-3 py-1.5 text-xs font-semibold text-[#0F4C81] hover:bg-sky-50 disabled:opacity-60 dark:border-sky-500 dark:bg-slate-900 dark:text-sky-300 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            {building ? 'Packing...' : `Download public_html ZIP`}
          </button>
          <button
            type="button"
            onClick={() => void handleBuildAndDownload('full')}
            disabled={building}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-60"
            title={`Full package: ${HOSTINGER_PACKAGE_FILENAME} (public_html only: ${HOSTINGER_PUBLIC_HTML_FILENAME})`}
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            {building ? 'Hashing & Packing ZIP...' : `Full Starter ZIP`}
          </button>
        </div>
      </div>

      {/* Explicit Hard Boundaries */}
      <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-md border border-amber-200 bg-amber-50/70 p-3 text-[11px] text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
          <div className="font-mono text-[10px] font-bold">DETECTED_ONLY</div>
          <div className="mt-1">Website visits are never treated as cryptographic Windows device binding.</div>
        </div>
        <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-700 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
          <div className="flex items-center gap-1.5 font-mono text-[10px] font-bold text-slate-900 dark:text-slate-100">
            <Database className="h-3 w-3 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            SEPARATE_MYSQL_DBS
          </div>
          <div className="mt-1">JOE and ALITA use distinct schemas, users, and credentials above webroot.</div>
        </div>
        <div className="rounded-md border border-red-200 bg-red-50/70 p-3 text-[11px] text-red-950 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
          <div className="flex items-center gap-1.5 font-mono text-[10px] font-bold">
            <ShieldAlert className="h-3 w-3" aria-hidden="true" />
            CHILD_PROTECTION: DISABLED
          </div>
          <div className="mt-1">Public route hard-locked to HTTP 403. Zero case records exposed.</div>
        </div>
        <div className="rounded-md border border-red-200 bg-red-50/70 p-3 text-[11px] text-red-950 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
          <div className="flex items-center gap-1.5 font-mono text-[10px] font-bold">
            <Terminal className="h-3 w-3" aria-hidden="true" />
            POLICE_INGEST: HTTP 503
          </div>
          <div className="mt-1">Disabled until a lawful, authorized institutional interface exists.</div>
        </div>
      </div>

      {buildError && (
        <div className="mt-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
          {buildError}
        </div>
      )}

      {buildSummary && (
        <div className="mt-4 rounded-md border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5 text-xs text-emerald-950 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200">
          <div className="font-semibold">
            Built &amp; downloaded <code className="font-mono">{buildSummary.filename}</code> ({buildSummary.fileCount}{' '}
            files incl. <code>MANIFEST.json</code> &amp; <code>SHA256SUMS</code>, {(buildSummary.totalBytes / 1024).toFixed(1)}{' '}
            KB uncompressed).
          </div>
          <div className="mt-1 font-mono text-[10px] break-all">
            SHA256SUMS digest: {buildSummary.digest}
          </div>
        </div>
      )}

      {verifyResult && (
        <div className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {verifyResult.checks.map((c) => (
            <div
              key={c.id}
              className={`flex items-start gap-2 rounded-md border p-2.5 text-[11px] ${
                c.passed
                  ? 'border-emerald-200 bg-emerald-50/60 text-emerald-950 dark:border-emerald-900/50 dark:bg-emerald-950/25 dark:text-emerald-200'
                  : 'border-red-200 bg-red-50/60 text-red-950 dark:border-red-900/50 dark:bg-red-950/25 dark:text-red-200'
              }`}
            >
              {c.passed ? (
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              )}
              <div>
                <div className="font-semibold">{c.label}</div>
                <div className="mt-0.5 opacity-80">{c.detail}</div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* GitHub Single-Source-of-Truth (gh CLI) Workflow */}
      <div className="mt-4 rounded-md border border-slate-200 bg-slate-50 p-4 text-xs dark:border-slate-800 dark:bg-slate-950">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
              <GitBranch className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
              <span>GitHub CLI (gh) Single-Source-of-Truth — Kelronmos</span>
            </div>
            <p className="mt-1 text-slate-600 dark:text-slate-400">
              Keep no GitHub token in this app, ZIP, scripts, Hostinger <code className="font-mono">public_html/</code>, or database. Use local{' '}
              <code className="font-mono">gh</code> auth, confirm the exact repository below, test locally, and push only after explicit approval.
            </p>
          </div>
          <span
            className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold whitespace-nowrap ${
              repoChoice === 'UNCONFIRMED'
                ? 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
                : 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
            }`}
          >
            {repoChoice === 'UNCONFIRMED' ? 'REPO_CONFIRMATION_REQUIRED' : `TARGET: Kelronmos/${targetRepo}`}
          </span>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setRepoChoice('SWI_V2')}
            className={`rounded-md border px-2.5 py-1 font-mono text-[11px] font-semibold ${
              repoChoice === 'SWI_V2'
                ? 'border-[#0F4C81] bg-[#0F4C81] text-white'
                : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200'
            }`}
          >
            Kelronmos/SWI-V2-Modules-11-22
          </button>
          <button
            type="button"
            onClick={() => setRepoChoice('CUSTOM')}
            className={`rounded-md border px-2.5 py-1 text-[11px] font-semibold ${
              repoChoice === 'CUSTOM'
                ? 'border-[#0F4C81] bg-[#0F4C81] text-white'
                : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200'
            }`}
          >
            Different Hostinger Repo
          </button>
          {repoChoice === 'CUSTOM' && (
            <input
              type="text"
              value={customRepo}
              onChange={(e) => setCustomRepo(e.target.value)}
              placeholder="REPOSITORY-NAME"
              aria-label="Custom GitHub repository name under Kelronmos"
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-[11px] text-slate-900 focus:border-[#0F4C81] focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
          )}
          <button
            type="button"
            onClick={() => void handleCopyGh()}
            className="ml-auto inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          >
            {copiedGh ? <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
            {copiedGh ? 'Copied' : 'Copy Commands'}
          </button>
        </div>

        <pre className="mt-2.5 overflow-x-auto rounded-md border border-slate-200 bg-white p-2.5 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200">
          {ghCommands}
        </pre>
        <div className="mt-2 font-mono text-[10px] text-slate-500">
          unapproved_git_push: REFUSE · remote_auth_in_browser: NOT_PERFORMED · note: sandbox does not hold your Kelronmos gh session
        </div>
      </div>

      {/* Package File Inspector */}
      <div className="mt-5 grid gap-4 lg:grid-cols-[280px_1fr]">
        <div className="max-h-[420px] space-y-3 overflow-y-auto rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
          {grouped.map(([group, groupFiles]) => (
            <div key={group}>
              <div className="mb-1 px-1.5 font-mono text-[10px] font-semibold tracking-wide text-slate-500 uppercase">
                {GROUP_LABELS[group]}
              </div>
              <div className="space-y-0.5">
                {groupFiles.map((file) => {
                  const active = file.path === selectedFile?.path;
                  return (
                    <button
                      key={file.path}
                      type="button"
                      onClick={() => setSelectedPath(file.path)}
                      className={`flex w-full items-center gap-1.5 rounded px-2 py-1 text-left font-mono text-[11px] transition-colors ${
                        active
                          ? 'bg-[#0F4C81] text-white'
                          : 'text-slate-700 hover:bg-slate-200/70 dark:text-slate-300 dark:hover:bg-slate-800'
                      }`}
                    >
                      <FileCode2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                      <span className="truncate">{file.path.split('/').pop()}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>

        {selectedFile && (
          <div className="flex min-w-0 flex-col rounded-md border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-3 py-2 dark:border-slate-800">
              <div className="min-w-0">
                <div className="truncate font-mono text-[11px] font-semibold text-slate-900 dark:text-slate-100">
                  {selectedFile.path}
                </div>
                <div className="text-[11px] text-slate-500">{selectedFile.description}</div>
              </div>
              <span className="font-mono text-[10px] text-slate-500 whitespace-nowrap">
                {selectedFile.content.length} chars
              </span>
            </div>
            <pre className="max-h-[360px] flex-1 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-slate-800 dark:text-slate-200">
              {selectedFile.content}
            </pre>
          </div>
        )}
      </div>
    </section>
  );
}
