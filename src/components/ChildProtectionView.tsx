import { useState } from 'react';
import JSZip from 'jszip';
import { jsPDF } from 'jspdf';
import QRCode from 'qrcode';
import {
  CheckCircle2,
  Download,
  HeartHandshake,
  Lock,
  Phone,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { triggerBlobDownload } from '@/src/engine/crypto';
import { sha256HexBytes } from '@/src/engine/reportEngine';
import {
  BOTSWANA_INSTITUTIONS,
  evaluatePoliceIngestRequest,
  runChildProtectionAcceptanceTests,
  SAFEGUARDING_ROLE_MATRIX,
  SAFEGUARDING_WORKFLOW_STEPS,
  SWI_CHILD_PROTECTION_CONFIG,
  type ChildProtectionTestResult,
} from '@/src/swi/childProtection';

type CpTab = 'safeguarding' | 'police_ingest' | 'evidence' | 'access_tests';

export function ChildProtectionView() {
  const [tab, setTab] = useState<CpTab>('safeguarding');

  // Interactive SWI_POLICE_INGEST evaluator
  const [institutionVerified, setInstitutionVerified] = useState(false);
  const [officerAuthorized, setOfficerAuthorized] = useState(false);
  const [legalBasisRecorded, setLegalBasisRecorded] = useState(true);
  const [withinCaseScope, setWithinCaseScope] = useState(true);
  const [bulkExportRequested, setBulkExportRequested] = useState(false);
  const [minimumNecessaryConfirmed, setMinimumNecessaryConfirmed] = useState(true);
  const [parentNotificationWithheld, setParentNotificationWithheld] = useState(false);
  const [safeguardingExceptionReason, setSafeguardingExceptionReason] = useState('');

  const [testResults, setTestResults] = useState<ChildProtectionTestResult[] | null>(null);
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const ingestDecision = evaluatePoliceIngestRequest({
    institutionVerified,
    officerAuthorized,
    legalBasisRecorded,
    withinCaseScope,
    bulkExportRequested,
    minimumNecessaryConfirmed,
    parentNotificationWithheld,
    safeguardingExceptionReason,
  });

  const handleDownloadSampleCasePackage = async () => {
    const randomRefBytes = new Uint8Array(6);
    crypto.getRandomValues(randomRefBytes);
    const refId = `SWI-CP-SYN-${Array.from(randomRefBytes, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase()}`;
    const ts = new Date().toISOString();

    // Privacy invariant: QR contains ONLY random verification reference — NEVER name, school, location, or allegations.
    const qrPayload = JSON.stringify({
      issuer: 'SWI',
      verification_ref: refId,
      classification: 'CHILD_PROTECTION_SAMPLE_TEMPLATE',
      personal_data_included: false,
      signature_status: 'NOT_SIGNED',
    });
    const qrDataUrl = await QRCode.toDataURL(qrPayload, { width: 220, margin: 2 });

    const caseRecord = JSON.stringify(
      {
        case_reference: refId,
        synthetic_template: true,
        classification: 'CHILD_PROTECTION_CONFIDENTIAL',
        created_at: ts,
        note: 'Empty synthetic template. Never store real child details in a shared Desktop folder.',
      },
      null,
      2,
    );
    const evidenceManifest = JSON.stringify(
      {
        evidence_id: `SWI-EVIDENCE-${refId}`,
        case_reference: refId,
        source_type: 'USER_SUBMITTED',
        original_preserved: true,
        collection_time: ts,
        received_time: ts,
        sha256: await sha256HexBytes(caseRecord),
        custody_events: [],
        access_history: [],
        disclosure_status: 'NOT_DISCLOSED',
        verification_status: 'PENDING',
        classification: 'CHILD_PROTECTION_CONFIDENTIAL',
      },
      null,
      2,
    );
    const custodyLedger = JSON.stringify([{ event: 'TEMPLATE_CREATED', timestamp: ts, actor: 'LOCAL_OPERATOR' }], null, 2);
    const disclosureHistory = JSON.stringify([], null, 2);
    const caseSummaryHtml = `<!doctype html><html lang="en"><head><meta charset="utf-8"/><title>${refId}</title><style>body{font-family:system-ui,sans-serif;padding:24px;color:#0f172a;background:#f8fafc;}.card{max-width:760px;margin:0 auto;background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:24px;}.mono{font-family:monospace;font-size:12px;}</style></head><body><div class="card"><h1>SWI Child Protection Case Template</h1><p class="mono">Reference: ${refId} (SYNTHETIC TEMPLATE — NO PERSONAL DATA)</p><p>Do not store confidential child-protection records in publicly accessible shared Desktop folders.</p><img src="${qrDataUrl}" alt="Verification reference QR" width="160" height="160"/><p class="mono">QR contains only random verification reference.</p></div></body></html>`;

    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(15);
    doc.setTextColor(15, 76, 129);
    doc.text('SWI Child Protection Verification Template', 40, 48);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.setTextColor(51, 65, 85);
    doc.text(`Verification Ref: ${refId} (SYNTHETIC TEMPLATE — NO PERSONAL DATA)`, 40, 70);
    doc.text(`Generated UTC: ${ts}`, 40, 86);
    doc.text('QR encodes ONLY the random verification reference. No name, school, or allegation.', 40, 102);
    doc.addImage(qrDataUrl, 'PNG', 40, 124, 140, 140);
    const pdfBytes = new Uint8Array(doc.output('arraybuffer'));

    const files: Array<[string, string | Uint8Array]> = [
      ['case-summary.html', caseSummaryHtml],
      ['case-record.json', caseRecord],
      ['evidence-manifest.json', evidenceManifest],
      ['custody-ledger.json', custodyLedger],
      ['disclosure-history.json', disclosureHistory],
      ['verification.pdf', pdfBytes],
    ];
    const hashLines: string[] = [];
    for (const [name, content] of files) {
      hashLines.push(`${await sha256HexBytes(content)}  ${name}`);
    }
    const sha256sums = `${hashLines.join('\n')}\n`;

    const zip = new JSZip();
    const root = zip.folder(`SWI-REPORTS/CHILD-PROTECTION/${refId}`);
    if (root) {
      for (const [name, content] of files) root.file(name, content);
      root.file('SHA256SUMS', sha256sums);
    }
    const blob = await zip.generateAsync({ type: 'blob' });
    triggerBlobDownload(blob, `${refId}-TEMPLATE.zip`);
    setExportStatus(`Downloaded privacy-safe synthetic template (${refId}-TEMPLATE.zip) with SHA256SUMS and reference-only QR.`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            SWI Child Protection &amp; Safeguarding (`SWI_POLICE_INGEST`)
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Protect the child first. Preserve evidence responsibly. Share information only with the right authority, for a lawful purpose, within a defined scope. Not a child-surveillance system.
          </p>
        </div>
        <button
          type="button"
          onClick={() =>
            triggerBlobDownload(
              new Blob([JSON.stringify(SWI_CHILD_PROTECTION_CONFIG, null, 2)], { type: 'application/json' }),
              'swi-child-protection-config.json',
            )
          }
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          Download Config JSON
        </button>
      </div>

      {/* Botswana Emergency Safety Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-200 bg-red-50/80 px-4 py-3 text-xs text-red-950 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
        <div className="flex items-start gap-2.5">
          <Phone className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <div>
            <strong>Immediate Danger in Botswana? Call 999.</strong> Never wait for software or an AI score when a child may be in danger or needs urgent medical help. Direct police API is <span className="font-mono font-semibold">NOT_CONFIGURED</span>.
          </div>
        </div>
        <a
          href="https://www.police.gov.bw/"
          target="_blank"
          rel="noopener noreferrer"
          className="rounded-md border border-red-300 bg-white px-3 py-1 font-semibold text-red-900 hover:bg-red-50 whitespace-nowrap dark:border-red-800 dark:bg-slate-900 dark:text-red-200"
        >
          Botswana Police Service
        </a>
      </div>

      {/* Navigation Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-slate-200 pb-2 dark:border-slate-800" role="tablist">
        {([
          ['safeguarding', 'Safeguarding & Botswana Institutions', HeartHandshake],
          ['police_ingest', 'SWI_POLICE_INGEST Gate', ShieldAlert],
          ['evidence', 'Evidence Preservation & Export', ShieldCheck],
          ['access_tests', 'Roles & 12 Acceptance Tests', Lock],
        ] as Array<[CpTab, string, typeof ShieldCheck]>).map(([id, label, Icon]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
              tab === id
                ? 'bg-[#0F4C81] text-white'
                : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
            }`}
          >
            <Icon className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* Tab 1: Safeguarding & Botswana Institutions */}
      {tab === 'safeguarding' && (
        <div className="space-y-6">
          <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              7-Step Child Safeguarding Workflow
            </h2>
            <p className="mt-1 text-slate-500">
              SWI does not accuse people, determine guilt, conduct investigative interviews, or make children repeat traumatic disclosures to an AI assistant.
            </p>
            <div className="mt-3 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              {SAFEGUARDING_WORKFLOW_STEPS.map((s) => (
                <div key={s.num} className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
                  <div className="font-mono text-[10px] font-bold text-[#0F4C81] dark:text-sky-400">STEP {s.num}</div>
                  <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">{s.title}</div>
                  <p className="mt-1 text-[11px] text-slate-500">{s.detail}</p>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Botswana-First Institutions &amp; Legal Context
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                Context references Children Act 2009 s.43 reporting and Data Protection Act 2024 (commenced 14 January 2025). Formal legal review is required before live deployment.
              </p>
            </div>
            <div className="divide-y divide-slate-200 text-xs dark:divide-slate-800">
              {BOTSWANA_INSTITUTIONS.map((inst) => (
                <div key={inst.name} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{inst.name}</div>
                    <div className="text-slate-500">{inst.role}</div>
                  </div>
                  <span className="font-mono text-[11px] font-semibold text-[#0F4C81] dark:text-sky-400 whitespace-nowrap">
                    {inst.contact}
                  </span>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* Tab 2: SWI_POLICE_INGEST Gate */}
      {tab === 'police_ingest' && (
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                `SWI_POLICE_INGEST` Authorization Gate (Manual Handoff Mode)
              </h2>
              <p className="text-slate-500">
                No public Botswana Police API is assumed (`direct_api: NOT_CONFIGURED`). Test scope and authority checks below.
              </p>
            </div>
            <span
              className={`rounded border px-2.5 py-1 font-mono text-[11px] font-bold ${
                ingestDecision.decision === 'PERMIT_MANUAL_HANDOFF'
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                  : ingestDecision.decision === 'HOLD_LEGAL_REVIEW'
                  ? 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
                  : 'border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200'
              }`}
            >
              {ingestDecision.decision}
            </span>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={institutionVerified} onChange={(e) => setInstitutionVerified(e.target.checked)} />
              <span>Institution identity verified</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={officerAuthorized} onChange={(e) => setOfficerAuthorized(e.target.checked)} />
              <span>Individual officer authorized</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={legalBasisRecorded} onChange={(e) => setLegalBasisRecorded(e.target.checked)} />
              <span>Legal basis recorded</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={withinCaseScope} onChange={(e) => setWithinCaseScope(e.target.checked)} />
              <span>Strictly within case scope</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={minimumNecessaryConfirmed} onChange={(e) => setMinimumNecessaryConfirmed(e.target.checked)} />
              <span>Minimum necessary data confirmed</span>
            </label>
            <label className="flex items-center gap-2 text-red-800 dark:text-red-300">
              <input type="checkbox" checked={bulkExportRequested} onChange={(e) => setBulkExportRequested(e.target.checked)} />
              <span>Request bulk export (must REFUSE)</span>
            </label>
          </div>

          <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
            <label className="flex items-center gap-2 font-medium">
              <input
                type="checkbox"
                checked={parentNotificationWithheld}
                onChange={(e) => setParentNotificationWithheld(e.target.checked)}
              />
              <span>Withhold parent/guardian notification under safeguarding exception</span>
            </label>
            {parentNotificationWithheld && (
              <input
                type="text"
                value={safeguardingExceptionReason}
                onChange={(e) => setSafeguardingExceptionReason(e.target.value)}
                placeholder="Document specific safeguarding reason (required to avoid HOLD)..."
                className="mt-2 w-full rounded border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900"
              />
            )}
          </div>

          <div className="rounded-md border border-slate-200 bg-slate-50 px-4 py-3 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
            {ingestDecision.reason}
          </div>
        </section>
      )}

      {/* Tab 3: Evidence Preservation & Protected Export */}
      {tab === 'evidence' && (
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Protected Case Evidence Package (`Desktop/SWI-REPORTS/CHILD-PROTECTION/`)
              </h2>
              <p className="mt-1 text-slate-500">
                Never save real confidential child-protection records in a publicly accessible shared Desktop folder. QR codes contain ONLY a random verification reference—zero names, schools, locations, or allegations.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleDownloadSampleCasePackage()}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-4 py-2 font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Download Empty Template ZIP
            </button>
          </div>

          {exportStatus && (
            <div className="rounded-md border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200">
              {exportStatus}
            </div>
          )}

          <pre className="overflow-x-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
{`Desktop/SWI-REPORTS/CHILD-PROTECTION/<CASE-REFERENCE>/
├── case-summary.html
├── case-record.json
├── evidence-manifest.json
├── custody-ledger.json
├── disclosure-history.json
├── verification.pdf
└── SHA256SUMS`}
          </pre>
        </section>
      )}

      {/* Tab 4: Access Control & 12 Acceptance Tests */}
      {tab === 'access_tests' && (
        <div className="space-y-6">
          <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Privacy &amp; Role Access Matrix</h2>
            </div>
            <div className="divide-y divide-slate-200 text-xs dark:divide-slate-800">
              {SAFEGUARDING_ROLE_MATRIX.map((r) => (
                <div key={r.role} className="flex flex-wrap items-center justify-between gap-3 px-5 py-2.5">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">{r.role}</span>
                  <span className="text-slate-600 dark:text-slate-400">{r.access}</span>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                12 Child Protection Acceptance Checks (Config &amp; Gate Logic)
              </h2>
              <button
                type="button"
                onClick={() => setTestResults(runChildProtectionAcceptanceTests())}
                className="rounded-md bg-[#0F4C81] px-3.5 py-1.5 font-semibold text-white hover:bg-[#0c3d68]"
              >
                Run 12 Checks
              </button>
            </div>
            {testResults ? (
              <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
                {testResults.map((t) => (
                  <div key={t.id} className="flex items-center justify-between gap-3 py-2">
                    <div className="flex items-center gap-2">
                      <CheckCircle2
                        className={`h-3.5 w-3.5 shrink-0 ${t.passed ? 'text-emerald-600' : 'text-red-600'}`}
                        aria-hidden="true"
                      />
                      <span className="text-slate-800 dark:text-slate-200">
                        {t.id}. {t.name}
                      </span>
                    </div>
                    <span className="font-mono text-[10px] font-semibold text-slate-600 dark:text-slate-400">
                      {t.passed ? 'PASS' : 'FAIL'} · {t.detail}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="mt-3 text-slate-500">Click Run 12 Checks to verify policy flags and `SWI_POLICE_INGEST` refusal rules.</p>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
