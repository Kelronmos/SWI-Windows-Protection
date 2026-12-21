import { useState } from 'react';
import {
  CheckCircle2,
  Download,
  FileText,
  FolderDown,
  Package,
  QrCode,
  ShieldAlert,
} from 'lucide-react';
import { triggerBlobDownload } from '@/src/engine/crypto';
import {
  generateSwiReportBundle,
  REPORTING_ACCEPTANCE_CRITERIA,
  sha256HexBytes,
  type GeneratedReportBundle,
} from '@/src/engine/reportEngine';
import { saveReportToWindowsDesktop } from '@/src/services/desktopDeliveryClient';
import type {
  AgentConnectionState,
  AgentHealthResponse,
  EvidenceEntry,
  RepairExecutionRecord,
  SecurityFinding,
  TestCaseResult,
} from '@/src/types/swi';

interface SwiReportEngineViewProps {
  agentState: AgentConnectionState;
  agentHealth: AgentHealthResponse | null;
  findings: SecurityFinding[];
  executions: RepairExecutionRecord[];
  evidence: EvidenceEntry[];
  testResults: TestCaseResult[];
}

const PIPELINE_STEPS = [
  { num: '01', name: 'SEARCH', desc: 'Sources, device info, policies & dependencies' },
  { num: '02', name: 'IDENTIFY', desc: 'Source, device ref, runtime & scope' },
  { num: '03', name: 'GOVERN', desc: 'SWI gates, JOE, ALITA & S1–S9' },
  { num: '04', name: 'BUILD', desc: 'Bounded build or diagnostic tasks' },
  { num: '05', name: 'VERIFY', desc: 'Tests, postconditions & SHA-256 hashes' },
  { num: '06', name: 'REPORT', desc: 'HTML, JSON, PDF & offline QR' },
  { num: '07', name: 'PRESERVE', desc: 'Desktop/SWI-REPORTS/<RUN_ID>/' },
];

export function SwiReportEngineView({
  agentState,
  agentHealth,
  findings,
  executions,
  evidence,
  testResults,
}: SwiReportEngineViewProps) {
  const [workflowLabel, setWorkflowLabel] = useState('WINDOWS_INTEGRITY_AND_GOVERNANCE_RUN');
  const [generating, setGenerating] = useState(false);
  const [bundle, setBundle] = useState<GeneratedReportBundle | null>(null);
  const [desktopMsg, setDesktopMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const [verifyDraft, setVerifyDraft] = useState('');
  const [tamperResult, setTamperResult] = useState<{ ok: boolean; hash: string } | null>(null);

  const isLiveAgent = agentState === 'PAIRED_VERIFIED' && agentHealth !== null;

  const handleGenerate = async () => {
    setGenerating(true);
    setDesktopMsg(null);
    setTamperResult(null);
    try {
      const created = await generateSwiReportBundle({
        agentState,
        agentHealth,
        findings,
        executions,
        evidence,
        testResults,
        workflowLabel: workflowLabel.trim() || 'SWI_GOVERNED_RUN',
      });
      setBundle(created);
      setVerifyDraft(created.canonicalReport);
    } finally {
      setGenerating(false);
    }
  };

  const handleSaveDesktop = async () => {
    if (!bundle) return;
    setDesktopMsg(null);
    const res = await saveReportToWindowsDesktop(bundle);
    setDesktopMsg(
      res.ok
        ? { ok: true, text: `Saved directly to Windows Desktop: ${res.savedPath}` }
        : { ok: false, text: res.error || 'Could not save to Windows Desktop.' },
    );
  };

  const handleVerifyHash = async () => {
    if (!bundle) return;
    const computed = await sha256HexBytes(verifyDraft);
    setTamperResult({ ok: computed === bundle.reportHash, hash: computed });
  };

  const implementedCount = REPORTING_ACCEPTANCE_CRITERIA.filter(
    (c) => c.status === 'IMPLEMENTED_IN_APP',
  ).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            SWI Report Engine — Search → Govern → Build → Verify → Desktop
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Generates a complete, reproducible evidence package (<span className="font-mono">index.html</span>, <span className="font-mono">report.pdf</span>, 7 JSON files, <span className="font-mono">evidence/SHA256SUMS</span>, <span className="font-mono">qr/verification-qr.png</span>, and <span className="font-mono">README.txt</span>).
          </p>
        </div>
        <button
          type="button"
          disabled={generating}
          onClick={() => void handleGenerate()}
          className="inline-flex items-center gap-2 rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-60 whitespace-nowrap"
        >
          <Package className="h-4 w-4" aria-hidden="true" />
          {generating ? 'Building Package...' : 'Generate Evidence Package'}
        </button>
      </div>

      {/* 7-Stage Pipeline Strip */}
      <section className="grid gap-2 sm:grid-cols-2 lg:grid-cols-7 text-xs">
        {PIPELINE_STEPS.map((s) => (
          <div key={s.num} className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900">
            <div className="font-mono text-[10px] font-bold text-[#0F4C81] dark:text-sky-400">
              {s.num} · {s.name}
            </div>
            <p className="mt-1 text-[11px] text-slate-500">{s.desc}</p>
          </div>
        ))}
      </section>

      {/* Run Settings & Honest Origin Notice */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="min-w-0 flex-1">
            <label htmlFor="swi-workflow-label" className="block font-medium text-slate-700 dark:text-slate-300">
              Workflow Identifier
            </label>
            <input
              id="swi-workflow-label"
              type="text"
              value={workflowLabel}
              onChange={(e) => setWorkflowLabel(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div className="rounded-md border px-3 py-2 font-mono text-[11px] font-semibold border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
            ORIGIN: {isLiveAgent ? 'LOCAL_OBSERVATION (PAIRED)' : 'SYNTHETIC_TEST (SANDBOX)'}
          </div>
        </div>
        <p className="mt-2.5 text-slate-500">
          Privacy: Raw hardware serials are excluded from ordinary reports and QR codes (<span className="font-mono">LOCAL-DEVICE-REFERENCE</span> only). A QR hash is NOT a digital signature.
        </p>
      </section>

      {/* Generated Bundle Card */}
      {bundle && (
        <section className="space-y-5 rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
            <div>
              <h2 className="font-mono text-base font-bold text-[#0F4C81] dark:text-sky-400">
                Desktop/SWI-REPORTS/{bundle.runId}/
              </h2>
              <div className="mt-1 font-mono text-[11px] text-slate-500">
                Origin: {bundle.originLabel} · Device Ref: {bundle.deviceReference} · Signature: NOT_SIGNED
              </div>
              <div className="mt-2 space-y-1 font-mono text-[10px] text-slate-700 break-all dark:text-slate-300">
                <div><strong>REPORT_HASH:</strong> {bundle.reportHash}</div>
                <div><strong>MANIFEST_HASH:</strong> {bundle.manifestHash}</div>
              </div>
            </div>

            <div className="rounded-md border border-slate-200 bg-white p-2 text-center dark:border-slate-700">
              <img src={bundle.qrDataUrl} alt="Offline SWI Verification QR Code" className="h-32 w-32" />
              <div className="mt-1 flex items-center justify-center gap-1 font-mono text-[10px] text-slate-600">
                <QrCode className="h-3 w-3" aria-hidden="true" />
                <span>Offline QR</span>
              </div>
            </div>
          </div>

          {/* Delivery & Export Actions */}
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void handleSaveDesktop()}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-3.5 py-2 font-semibold text-white hover:bg-[#0c3d68]"
            >
              <FolderDown className="h-3.5 w-3.5" aria-hidden="true" />
              Save to Windows Desktop (Agent)
            </button>
            <button
              type="button"
              onClick={() => triggerBlobDownload(bundle.zipBlob, `${bundle.runId}-SWI-REPORT.zip`)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Download Complete ZIP
            </button>
            <button
              type="button"
              onClick={() => {
                const copy = new Uint8Array(bundle.pdfBytes.byteLength);
                copy.set(bundle.pdfBytes);
                triggerBlobDownload(new Blob([copy.buffer], { type: 'application/pdf' }), `${bundle.runId}-report.pdf`);
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
              Download report.pdf
            </button>
            <button
              type="button"
              onClick={() =>
                triggerBlobDownload(
                  new Blob([bundle.htmlContent], { type: 'text/html;charset=utf-8' }),
                  `${bundle.runId}-index.html`,
                )
              }
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              Download index.html (Offline)
            </button>
          </div>

          {desktopMsg && (
            <div
              className={`flex items-start gap-2 rounded-md border px-3 py-2 ${
                desktopMsg.ok
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
                  : 'border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200'
              }`}
            >
              {desktopMsg.ok ? (
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>{desktopMsg.text}</span>
            </div>
          )}

          {/* Offline Hash / Tamper Verification */}
          <div className="rounded-md border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Offline Integrity &amp; Tamper Check (Canonical Report)
              </div>
              <button
                type="button"
                onClick={() => void handleVerifyHash()}
                className="rounded-md bg-[#0F4C81] px-3 py-1 font-semibold text-white hover:bg-[#0c3d68]"
              >
                Recompute SHA-256
              </button>
            </div>
            <p className="mt-1 text-slate-500">Edit any single character below and click Recompute to confirm tampering invalidates the hash.</p>
            <textarea
              value={verifyDraft}
              onChange={(e) => setVerifyDraft(e.target.value)}
              rows={6}
              className="mt-2 w-full rounded border border-slate-300 bg-white p-2 font-mono text-[11px] text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
            {tamperResult && (
              <div
                className={`mt-2 rounded border px-3 py-2 font-mono text-[11px] break-all ${
                  tamperResult.ok
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                    : 'border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200'
                }`}
              >
                {tamperResult.ok ? 'MATCH — INTEGRITY INTACT' : 'MISMATCH — REPORT TAMPERED'} · {tamperResult.hash}
              </div>
            )}
          </div>

          {/* Packaged Files List & SHA256SUMS */}
          <div>
            <h3 className="font-semibold text-slate-900 dark:text-slate-100">evidence/SHA256SUMS</h3>
            <pre className="mt-1.5 max-h-52 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[10px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
              {bundle.sha256sums}
            </pre>
          </div>
        </section>
      )}

      {/* Honest 13-Item Reporting Acceptance Tests Checklist */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              SWI Reporting Acceptance Tests
            </h2>
            <p className="text-slate-500">
              Planning &amp; implementation tracker. Items verify on physical Windows hardware only when test evidence exists.
            </p>
          </div>
          <span className="font-mono font-semibold tabular-nums text-[#0F4C81] dark:text-sky-400">
            {implementedCount} / {REPORTING_ACCEPTANCE_CRITERIA.length} implemented in app
          </span>
        </div>
        <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
          {REPORTING_ACCEPTANCE_CRITERIA.map((item) => (
            <div key={item.id} className="flex flex-wrap items-start justify-between gap-3 py-2.5">
              <div className="min-w-0 flex-1">
                <div className="font-medium text-slate-900 dark:text-slate-100">
                  <span className="mr-2 font-mono text-[11px] text-slate-500">{String(item.id).padStart(2, '0')}</span>
                  {item.title}
                </div>
                <p className="mt-0.5 pl-6 text-slate-500">{item.note}</p>
              </div>
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold shrink-0 ${
                  item.status === 'IMPLEMENTED_IN_APP'
                    ? 'border-sky-300 bg-sky-50 text-sky-900 dark:border-sky-800 dark:bg-sky-950/40 dark:text-sky-200'
                    : 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
                }`}
              >
                {item.status}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
