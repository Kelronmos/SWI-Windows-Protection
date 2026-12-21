import { useState } from 'react';
import { BookmarkPlus, ChevronDown, ChevronRight, Download, Play, Printer, Trash2, X } from 'lucide-react';
import { DIAGNOSTIC_MODULES } from '@/src/data/diagnostics';
import { POLICY_REGISTRY, SBOM_INVENTORY } from '@/src/data/policies';
import { StatusLabel } from '@/src/components/StatusLabel';
import { buildZipBlob, scrubSecretsDeep, triggerBlobDownload } from '@/src/engine/crypto';
import type {
  DeviceBaseline,
  EvidenceEntry,
  ExportFormat,
  ExportPreset,
  NotificationItem,
  RepairExecutionRecord,
  SecurityFinding,
  TestCaseResult,
  UxMode,
} from '@/src/types/swi';

interface ReportsViewProps {
  uxMode: UxMode;
  device: DeviceBaseline;
  findings: SecurityFinding[];
  executions: RepairExecutionRecord[];
  evidence: EvidenceEntry[];
  testResults: TestCaseResult[];
  lastScanAt: string | null;
  redactPii: boolean;
  exportPresets: ExportPreset[];
  onToggleRedactPii: (val: boolean) => void;
  onSavePreset: (draft: Omit<ExportPreset, 'id' | 'createdAt' | 'lastUsedAt'>) => void;
  onDeletePreset: (id: string) => void;
  onMarkPresetUsed: (id: string) => void;
  onReviewRepair: (finding: SecurityFinding) => void;
  onLogExport: (format: string, redacted: boolean) => Promise<void>;
  selectedNotice?: NotificationItem | null;
  onDismissNotice?: () => void;
}

export function ReportsView({
  uxMode,
  device,
  findings,
  executions,
  evidence,
  testResults,
  lastScanAt,
  redactPii,
  exportPresets,
  onToggleRedactPii,
  onSavePreset,
  onDeletePreset,
  onMarkPresetUsed,
  onReviewRepair,
  onLogExport,
  selectedNotice,
  onDismissNotice,
}: ReportsViewProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [reportTab, setReportTab] = useState<'summary' | 'history' | 'package'>(
    uxMode === 'audit' ? 'package' : 'summary',
  );
  const [showPresetForm, setShowPresetForm] = useState(false);
  const [presetName, setPresetName] = useState('');
  const [presetFormat, setPresetFormat] = useState<ExportFormat>('pdf');
  const [presetTab, setPresetTab] = useState<'summary' | 'history' | 'package'>('summary');
  const [presetRedact, setPresetRedact] = useState(true);
  const [presetOpenOnly, setPresetOpenOnly] = useState(false);
  const [presetDesc, setPresetDesc] = useState('');
  const isUser = uxMode === 'user';

  const confirmedCount = findings.filter((f) => f.classification === 'CONFIRMED' && f.uiState !== 'VERIFIED').length;
  const suspectedCount = findings.filter((f) => f.classification === 'SUSPECTED').length;
  const investigationCount = findings.filter((f) => f.uiState === 'UNKNOWN' || f.swiState === 'UNKNOWN').length;
  const repairableCount = findings.filter((f) => f.recommendedRepairOpId && f.uiState !== 'VERIFIED').length;
  const verifiedCount = findings.filter((f) => f.uiState === 'VERIFIED').length;

  const buildPayload = (options?: { redact?: boolean; openOnly?: boolean }) => {
    const useRedact = options?.redact ?? redactPii;
    const useOpenOnly = options?.openOnly ?? false;
    const selectedFindings = useOpenOnly ? findings.filter((f) => f.uiState !== 'VERIFIED') : findings;
    const safeDevice = useRedact
      ? { ...device, hostname: '[REDACTED_HOSTNAME]', deviceId: '[REDACTED_DEVICE_ID]' }
      : device;
    return scrubSecretsDeep({
      project: 'SWI-WINDOWS-INTEGRITY-RECOVERY',
      commercialStatus: 'Free independent prototype — NOT Microsoft-approved or certified',
      exportedAt: new Date().toISOString(),
      personalInfoRedacted: useRedact,
      openFindingsOnly: useOpenOnly,
      dataResidency: 'LOCAL_DEVICE',
      device: safeDevice,
      summary: {
        checksSupported: DIAGNOSTIC_MODULES.filter((m) => m.supportedInPrototype).length,
        checksUnsupported: DIAGNOSTIC_MODULES.filter((m) => !m.supportedInPrototype).length,
        totalFindings: selectedFindings.length,
        confirmedCount,
        suspectedCount,
        investigationCount,
        verifiedCount,
      },
      findings: selectedFindings,
      executions,
      evidence,
      policiesCount: POLICY_REGISTRY.length,
      testResults,
      sbom: SBOM_INVENTORY,
      knownLimitations: [
        'Web preview uses simulated read-only discovery snapshots, not live Windows kernel execution.',
        'One experimental policy (EXP-AI-COPILOT-AUDIT) remains UNMAPPED.',
        'SHA-256 hash chaining detects post-hoc tampering only and does not attest observation truthfulness.',
        'No external security audit or Microsoft review has occurred.',
      ],
    });
  };

  const buildHtmlReport = (options?: { redact?: boolean; openOnly?: boolean }) => {
    const useRedact = options?.redact ?? redactPii;
    const useOpenOnly = options?.openOnly ?? false;
    const selectedFindings = useOpenOnly ? findings.filter((f) => f.uiState !== 'VERIFIED') : findings;
    const payload = buildPayload(options) as Record<string, unknown>;
    return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>SWI Windows Assessment Report</title>
<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:40px auto;padding:0 20px;color:#0f172a;line-height:1.5}h1{font-size:24px}table{width:100%;border-collapse:collapse;margin-top:16px}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left;font-size:13px}th{background:#f1f5f9}.note{background:#fef3c7;border:1px solid #fcd34d;padding:12px;border-radius:6px;font-size:13px;margin:16px 0}</style>
</head><body>
<h1>SWI Windows Assessment Report</h1>
<p>Independent free prototype — NOT an official Microsoft product. Personal info redacted: ${useRedact ? 'YES' : 'NO'}. Open findings only: ${useOpenOnly ? 'YES' : 'NO'}.</p>
<div class="note"><strong>Honest notice:</strong> This report summarizes a read-only prototype snapshot. Passing checks never imply invulnerability.</div>
<table><thead><tr><th>ID</th><th>Issue</th><th>Classification</th><th>State</th></tr></thead><tbody>
${selectedFindings.map((f) => `<tr><td>${f.id}</td><td>${f.title}</td><td>${f.classification}</td><td>${f.swiState}</td></tr>`).join('')}
</tbody></table>
<pre style="margin-top:24px;font-size:11px;overflow:auto;background:#f8fafc;padding:12px;border:1px solid #e2e8f0">${JSON.stringify(payload.summary, null, 2)}</pre>
</body></html>`;
  };

  const runExportFormat = async (
    format: ExportFormat,
    options?: { redact?: boolean; openOnly?: boolean; filenameSlug?: string },
  ) => {
    const useRedact = options?.redact ?? redactPii;
    const useOpenOnly = options?.openOnly ?? false;
    const slug = options?.filenameSlug ? `${options.filenameSlug}-` : '';
    const selectedFindings = useOpenOnly ? findings.filter((f) => f.uiState !== 'VERIFIED') : findings;

    if (format === 'json') {
      const content = JSON.stringify(buildPayload({ redact: useRedact, openOnly: useOpenOnly }), null, 2);
      triggerBlobDownload(new Blob([content], { type: 'application/json' }), `swi-${slug}assessment-report.json`);
    } else if (format === 'csv') {
      const header = 'ID,Category,Title,Classification,UI_State,SWI_State,Target\n';
      const rows = selectedFindings
        .map((f) =>
          [
            f.id,
            f.category,
            `"${f.title.replace(/"/g, '""')}"`,
            f.classification,
            f.uiState,
            f.swiState,
            `"${(useRedact ? '[REDACTED]' : f.target).replace(/"/g, '""')}"`,
          ].join(','),
        )
        .join('\n');
      triggerBlobDownload(new Blob([header + rows], { type: 'text/csv;charset=utf-8' }), `swi-${slug}findings.csv`);
    } else if (format === 'html') {
      triggerBlobDownload(
        new Blob([buildHtmlReport({ redact: useRedact, openOnly: useOpenOnly })], { type: 'text/html;charset=utf-8' }),
        `swi-${slug}assessment-report.html`,
      );
    } else if (format === 'zip') {
      const json = JSON.stringify(buildPayload({ redact: useRedact, openOnly: useOpenOnly }), null, 2);
      const csvHeader = 'ID,Title,Classification,SWI_State\n';
      const csvRows = selectedFindings.map((f) => `${f.id},"${f.title.replace(/"/g, '""')}",${f.classification},${f.swiState}`).join('\n');
      const readme = `SWI-WINDOWS-INTEGRITY-RECOVERY Evidence Package\nGenerated: ${new Date().toISOString()}\nPersonal Info Redacted: ${useRedact ? 'YES' : 'NO'}\nOpen Findings Only: ${useOpenOnly ? 'YES' : 'NO'}\nSecrets/Tokens/Passwords: SCRUBBED\n`;
      const blob = buildZipBlob([
        { filename: 'README.txt', content: readme },
        { filename: 'swi-assessment-report.json', content: json },
        { filename: 'swi-findings.csv', content: csvHeader + csvRows },
        { filename: 'swi-assessment-report.html', content: buildHtmlReport({ redact: useRedact, openOnly: useOpenOnly }) },
        { filename: 'sbom-inventory.json', content: JSON.stringify(SBOM_INVENTORY, null, 2) },
      ]);
      triggerBlobDownload(blob, `swi-${slug}evidence-package.zip`);
    } else if (format === 'pdf') {
      await onLogExport('pdf', useRedact);
      window.print();
      return;
    }

    await onLogExport(format, useRedact);
  };

  const handleSaveNewPreset = () => {
    const trimmed = presetName.trim();
    if (!trimmed) return;
    onSavePreset({
      name: trimmed,
      format: presetFormat,
      reportTab: presetTab,
      redactPersonalInfo: presetRedact,
      includeOnlyOpenFindings: presetOpenOnly,
      description: presetDesc.trim() || `${presetFormat.toUpperCase()} export (${presetRedact ? 'redacted' : 'full IDs'}${presetOpenOnly ? ', open findings only' : ''})`,
    });
    setPresetName('');
    setPresetDesc('');
    setShowPresetForm(false);
  };

  const handleRunPreset = async (preset: ExportPreset) => {
    setReportTab(preset.reportTab);
    onToggleRedactPii(preset.redactPersonalInfo);
    const slug = preset.name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')
      .slice(0, 32);
    await runExportFormat(preset.format, {
      redact: preset.redactPersonalInfo,
      openOnly: preset.includeOnlyOpenFindings,
      filenameSlug: slug,
    });
    onMarkPresetUsed(preset.id);
  };

  return (
    <div className="space-y-6 print-full">
      {selectedNotice && (
        <section
          aria-label="Selected Notice Report"
          className={`rounded-lg border p-4 text-xs ${
            selectedNotice.severity === 'ERROR'
              ? 'border-red-300 bg-red-50/80 text-red-950 dark:border-red-900/60 dark:bg-red-950/35 dark:text-red-200'
              : selectedNotice.severity === 'WARNING'
              ? 'border-amber-300 bg-amber-50/80 text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/35 dark:text-amber-200'
              : 'border-sky-300 bg-sky-50/80 text-sky-950 dark:border-sky-900/60 dark:bg-sky-950/35 dark:text-sky-200'
          }`}
        >
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded border border-current/25 bg-white/70 px-1.5 py-0.5 font-mono text-[10px] font-bold dark:bg-slate-900/50">
                  NOTICE REPORT · {selectedNotice.severity}
                </span>
                <span className="font-mono text-[10px] opacity-80">
                  {new Date(selectedNotice.timestamp).toLocaleString()}
                </span>
              </div>
              <h2 className="text-sm font-bold">{selectedNotice.title}</h2>
              <p className="leading-relaxed opacity-90">{selectedNotice.message}</p>
            </div>
            {onDismissNotice && (
              <button
                type="button"
                onClick={onDismissNotice}
                aria-label="Dismiss notice report"
                className="rounded p-1 opacity-70 hover:bg-black/5 hover:opacity-100"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            )}
          </div>
        </section>
      )}

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            {isUser ? 'Your Windows Assessment Report' : 'Repair Report Centre & Export'}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            {lastScanAt
              ? `Latest assessment: ${new Date(lastScanAt).toLocaleString()} · Stored locally on device`
              : 'Assessment snapshot ready'}
          </p>
        </div>

        <div className="no-print flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void runExportFormat('pdf')}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
          >
            <Printer className="h-3.5 w-3.5" aria-hidden="true" />
            Save PDF
          </button>
          <button
            type="button"
            onClick={() => void runExportFormat('html')}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            HTML
          </button>
          <button
            type="button"
            onClick={() => void runExportFormat('json')}
            className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            JSON
          </button>
          <button
            type="button"
            onClick={() => void runExportFormat('csv')}
            className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            CSV
          </button>
          <button
            type="button"
            onClick={() => void runExportFormat('zip')}
            className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            ZIP Package
          </button>
        </div>
      </div>

      {/* Saved Custom Export Presets */}
      <section className="no-print rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Saved Export Presets ({exportPresets.length})
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Save recurring security report configurations locally — zero uploads, secrets always scrubbed.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowPresetForm((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          >
            <BookmarkPlus className="h-3.5 w-3.5" aria-hidden="true" />
            {showPresetForm ? 'Cancel' : 'New Preset'}
          </button>
        </div>

        {showPresetForm && (
          <div className="mt-4 space-y-3 rounded-md border border-slate-200 bg-slate-50 p-4 text-xs dark:border-slate-800 dark:bg-slate-950">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="preset-name" className="block font-medium text-slate-700 dark:text-slate-300">
                  Preset Name
                </label>
                <input
                  id="preset-name"
                  type="text"
                  value={presetName}
                  onChange={(e) => setPresetName(e.target.value)}
                  placeholder="e.g. Monthly Audit CSV"
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900"
                />
              </div>
              <div>
                <label htmlFor="preset-desc" className="block font-medium text-slate-700 dark:text-slate-300">
                  Description (optional)
                </label>
                <input
                  id="preset-desc"
                  type="text"
                  value={presetDesc}
                  onChange={(e) => setPresetDesc(e.target.value)}
                  placeholder="Short note for recurring report"
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900"
                />
              </div>
              <div>
                <label htmlFor="preset-format" className="block font-medium text-slate-700 dark:text-slate-300">
                  Export Format
                </label>
                <select
                  id="preset-format"
                  value={presetFormat}
                  onChange={(e) => setPresetFormat(e.target.value as ExportFormat)}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
                >
                  <option value="pdf">PDF (print view)</option>
                  <option value="html">HTML report</option>
                  <option value="json">JSON evidence</option>
                  <option value="csv">CSV findings</option>
                  <option value="zip">ZIP package</option>
                </select>
              </div>
              <div>
                <label htmlFor="preset-tab" className="block font-medium text-slate-700 dark:text-slate-300">
                  Default Report Section
                </label>
                <select
                  id="preset-tab"
                  value={presetTab}
                  onChange={(e) => setPresetTab(e.target.value as 'summary' | 'history' | 'package')}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900"
                >
                  <option value="summary">Findings Summary</option>
                  <option value="history">Repair History</option>
                  <option value="package">SBOM &amp; Submission Summary</option>
                </select>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-5 pt-1">
              <label className="flex cursor-pointer items-center gap-2 text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={presetRedact}
                  onChange={(e) => setPresetRedact(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-300 text-[#0F4C81]"
                />
                <span>Exclude personal identifiers</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={presetOpenOnly}
                  onChange={(e) => setPresetOpenOnly(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-300 text-[#0F4C81]"
                />
                <span>Open findings only</span>
              </label>
            </div>
            <div className="pt-1">
              <button
                type="button"
                onClick={handleSaveNewPreset}
                disabled={!presetName.trim()}
                className="rounded-md bg-[#0F4C81] px-4 py-1.5 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-50"
              >
                Save Preset
              </button>
            </div>
          </div>
        )}

        <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
          {exportPresets.length === 0 ? (
            <p className="py-4 text-xs text-slate-500">
              No saved presets yet. Click &ldquo;New Preset&rdquo; to save a reusable export configuration.
            </p>
          ) : (
            exportPresets.map((preset) => (
              <div key={preset.id} className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">{preset.name}</span>
                    <span className="font-mono text-[11px] font-semibold text-[#0F4C81] uppercase dark:text-sky-400">
                      {preset.format}
                    </span>
                    <span className="text-[11px] text-slate-500">
                      {preset.redactPersonalInfo ? 'Redacted' : 'Full IDs'}
                      {preset.includeOnlyOpenFindings ? ' · Open only' : ' · All findings'}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    {preset.description}
                    {preset.lastUsedAt ? ` · Last exported ${new Date(preset.lastUsedAt).toLocaleString()}` : ''}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void handleRunPreset(preset)}
                    className="inline-flex items-center gap-1 rounded-md bg-[#0F4C81] px-3 py-1.5 font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
                  >
                    <Play className="h-3 w-3" aria-hidden="true" />
                    Export Now
                  </button>
                  <button
                    type="button"
                    onClick={() => onDeletePreset(preset.id)}
                    className="rounded-md p-1.5 text-slate-400 hover:bg-red-50 hover:text-red-700 dark:hover:bg-red-950/40 dark:hover:text-red-400"
                    aria-label={`Delete preset ${preset.name}`}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </section>

      <label className="no-print flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
        <input
          type="checkbox"
          checked={redactPii}
          onChange={(e) => onToggleRedactPii(e.target.checked)}
          className="h-4 w-4 rounded border-slate-300 text-[#0F4C81]"
        />
        <span>Exclude personal identifiers (hostname, device ID, paths) from ad-hoc exports. Passwords, keys, and tokens are always scrubbed.</span>
      </label>

      {/* Summary metrics */}
      <section className="grid grid-cols-2 gap-4 rounded-lg border border-slate-200 bg-white p-5 sm:grid-cols-3 lg:grid-cols-6 dark:border-slate-800 dark:bg-slate-900">
        {[
          { label: 'Checks completed', value: DIAGNOSTIC_MODULES.filter((m) => m.supportedInPrototype).length },
          { label: 'Total findings', value: findings.length },
          { label: 'Confirmed issues', value: confirmedCount },
          { label: 'Suspected', value: suspectedCount },
          { label: 'Need investigation', value: investigationCount },
          { label: 'Repairs available', value: repairableCount },
        ].map((item) => (
          <div key={item.label}>
            <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">{item.value}</div>
            <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{item.label}</div>
          </div>
        ))}
      </section>

      <div className="no-print flex items-center gap-1 border-b border-slate-200 dark:border-slate-800">
        {([
          ['summary', isUser ? 'Findings & Recommended Fixes' : 'Findings Report'],
          ['history', 'Repair History'],
          ['package', 'SBOM & Submission Summary'],
        ] as const).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setReportTab(key)}
            className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition-colors ${
              reportTab === key
                ? 'border-[#0F4C81] text-[#0F4C81] dark:border-sky-400 dark:text-sky-400'
                : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {reportTab === 'summary' && (
        <section className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900">
          {findings.map((f) => {
            const open = expandedId === f.id;
            return (
              <div key={f.id} className="px-5 py-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <button
                    type="button"
                    onClick={() => setExpandedId(open ? null : f.id)}
                    className="flex min-w-0 flex-1 items-start gap-2.5 text-left"
                    aria-expanded={open}
                  >
                    {open ? (
                      <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                    )}
                    <div className="space-y-1">
                      <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                        {f.classification === 'CONFIRMED'
                          ? 'Confirmed issue'
                          : f.classification === 'VERIFIED'
                          ? 'Resolved & verified'
                          : 'Suspected / observed — needs review'}
                        {f.recommendedRepairOpId && f.uiState !== 'VERIFIED' ? ' · Repair available · Requires your approval' : ''}
                      </div>
                      <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">{f.title}</div>
                      <p className="text-xs text-slate-600 dark:text-slate-400">{f.summary}</p>
                    </div>
                  </button>

                  <div className="flex items-center gap-3">
                    <StatusLabel state={f.uiState} plainLanguage={isUser} />
                    {f.recommendedRepairOpId && f.uiState !== 'VERIFIED' && (
                      <button
                        type="button"
                        onClick={() => onReviewRepair(f)}
                        className="no-print rounded-md bg-[#0F4C81] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
                      >
                        Review Fix
                      </button>
                    )}
                  </div>
                </div>

                {open && (
                  <div className="mt-3 ml-6 space-y-2 border-t border-slate-200 pt-3 text-xs dark:border-slate-800">
                    <div>
                      <span className="font-semibold text-slate-800 dark:text-slate-200">What we know vs don&apos;t know: </span>
                      <span className="text-slate-600 dark:text-slate-400">{f.uncertaintyNote}</span>
                    </div>
                    {!isUser && (
                      <div className="font-mono text-[11px] text-slate-500">
                        Target: {f.target} · Policies: {f.policyIds.join(', ')} · Evidence: {f.evidenceIds.join(', ')}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </section>
      )}

      {reportTab === 'history' && (
        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          {executions.length === 0 ? (
            <div className="px-5 py-8 text-center text-xs text-slate-500">
              No repair or diagnostic executions recorded yet in this session.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {executions.map((ex) => (
                <div key={ex.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-xs">
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{ex.repairTitle}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                      {ex.id} · Target: {ex.target} · {new Date(ex.completedAt).toLocaleString()}
                    </div>
                    <div className="mt-0.5 text-slate-600 dark:text-slate-400">{ex.postCheckSummary}</div>
                  </div>
                  <StatusLabel state={ex.finalState} plainLanguage={isUser} />
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {reportTab === 'package' && (
        <div className="space-y-4">
          <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Independent Submission &amp; Limitations Summary</h2>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-600 dark:text-slate-400">
              <li>Status: Free independent prototype — NOT Microsoft-approved, certified, or endorsed.</li>
              <li>Browser preview executes simulated read-only discovery snapshots; no host Windows kernel changes occur.</li>
              <li>Experimental Copilot audit policy remains explicitly UNMAPPED.</li>
              <li>Test suite status: {testResults.filter((t) => t.passed).length}/36 local deterministic tests passed.</li>
            </ul>
          </section>

          <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Software Bill of Materials (SBOM)</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <tr>
                    <th className="px-5 py-2 font-medium">Component</th>
                    <th className="px-5 py-2 font-medium">Version</th>
                    <th className="px-5 py-2 font-medium">License</th>
                    <th className="px-5 py-2 font-medium">Purpose</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {SBOM_INVENTORY.map((s) => (
                    <tr key={s.name}>
                      <td className="px-5 py-2 font-mono font-semibold text-slate-900 dark:text-slate-100">{s.name}</td>
                      <td className="px-5 py-2 font-mono text-slate-600 dark:text-slate-400">{s.version}</td>
                      <td className="px-5 py-2 text-slate-600 dark:text-slate-400">{s.license}</td>
                      <td className="px-5 py-2 text-slate-600 dark:text-slate-400">{s.purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
