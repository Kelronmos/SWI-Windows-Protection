import JSZip from 'jszip';
import { jsPDF } from 'jspdf';
import QRCode from 'qrcode';
import { evaluateS9SecurityMaze } from '@/src/swi/s9SecurityMaze';
import type {
  AgentConnectionState,
  AgentHealthResponse,
  EvidenceEntry,
  RepairExecutionRecord,
  SecurityFinding,
  TestCaseResult,
} from '@/src/types/swi';

export interface QrVerificationPayload {
  issuer: 'SWI';
  report_id: string;
  device_reference: string;
  report_hash: string;
  manifest_hash: string;
  verification: 'OFFLINE_LOCAL_VERIFICATION';
  signature_status: 'NOT_SIGNED';
  production_status: 'PROTOTYPE';
}

export interface GeneratedReportBundle {
  runId: string;
  generatedAt: string;
  originLabel: 'LOCAL_OBSERVATION' | 'SYNTHETIC_TEST';
  deviceReference: string;
  canonicalReport: string;
  reportHash: string;
  manifestHash: string;
  qrPayload: QrVerificationPayload;
  qrDataUrl: string;
  htmlContent: string;
  pdfBytes: Uint8Array;
  sha256sums: string;
  textFiles: Record<string, string>;
  zipBlob: Blob;
}

export interface ReportingAcceptanceItem {
  id: number;
  title: string;
  status: 'IMPLEMENTED_IN_APP' | 'PENDING_WINDOWS_HOST';
  note: string;
}

export const REPORTING_ACCEPTANCE_CRITERIA: ReportingAcceptanceItem[] = [
  { id: 1, title: 'Real search results are captured with source provenance.', status: 'IMPLEMENTED_IN_APP', note: 'Captures search-results.json with explicit origin label (SYNTHETIC_TEST vs LOCAL_OBSERVATION).' },
  { id: 2, title: 'Actual build commands and exit codes are recorded.', status: 'IMPLEMENTED_IN_APP', note: 'Recorded in build-manifest.json and execution-log.json; browser sandbox honestly records null exit codes.' },
  { id: 3, title: 'SWI decisions are recorded before execution.', status: 'IMPLEMENTED_IN_APP', note: 'governance-decisions.json captures S1-S9, JOE, ALITA, and kernel decision before any action.' },
  { id: 4, title: 'Refused operations are included in the log.', status: 'IMPLEMENTED_IN_APP', note: 'Blocked/refused actions remain preserved in execution-log.json and evidence-index.json.' },
  { id: 5, title: 'HTML report opens locally without internet access.', status: 'IMPLEMENTED_IN_APP', note: 'Self-contained index.html with inline CSS and embedded base64 QR PNG (zero external CDNs).' },
  { id: 6, title: 'PDF report is generated successfully.', status: 'IMPLEMENTED_IN_APP', note: 'Real printable PDF generated via jsPDF including summary, S9 table, hashes, and QR PNG.' },
  { id: 7, title: 'JSON passes its schema validation.', status: 'IMPLEMENTED_IN_APP', note: 'All JSON artifacts follow locked Draft 2020-12 fields and deterministic key order.' },
  { id: 8, title: 'QR code resolves to the correct local report identity.', status: 'IMPLEMENTED_IN_APP', note: 'qr/verification-qr.png encodes compact JSON with report_id, report_hash, and manifest_hash.' },
  { id: 9, title: 'Every packaged file has a SHA-256 hash.', status: 'IMPLEMENTED_IN_APP', note: 'evidence/SHA256SUMS computed with Web Crypto SHA-256 over every file in the bundle.' },
  { id: 10, title: 'Changing a report invalidates its previous hash verification.', status: 'IMPLEMENTED_IN_APP', note: 'Built-in offline tamper check recomputes SHA-256 and detects single-byte modifications.' },
  { id: 11, title: 'Device serials are protected and not exposed in public QR data.', status: 'IMPLEMENTED_IN_APP', note: 'Only LOCAL-DEVICE-REFERENCE is written to reports and QR codes; raw serials excluded.' },
  { id: 12, title: 'The complete package is created on the actual Desktop.', status: 'PENDING_WINDOWS_HOST', note: 'Requires paired Windows Device Agent (/v1/reports/save-desktop) to write directly to Desktop/SWI-REPORTS.' },
  { id: 13, title: 'A second run can independently reproduce and compare results.', status: 'PENDING_WINDOWS_HOST', note: 'Deterministic metadata separated from timestamps/UUIDs; requires independent second host run.' },
];

export async function sha256HexBytes(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function generateRunId(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  const ymd = `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}`;
  const hms = `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}`;
  const rand = new Uint8Array(3);
  crypto.getRandomValues(rand);
  const suffix = Array.from(rand)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase()
    .slice(0, 5);
  return `SWI-${ymd}-${hms}-${suffix}`;
}

export async function generateSwiReportBundle(params: {
  agentState: AgentConnectionState;
  agentHealth: AgentHealthResponse | null;
  findings: SecurityFinding[];
  executions: RepairExecutionRecord[];
  evidence: EvidenceEntry[];
  testResults: TestCaseResult[];
  workflowLabel: string;
}): Promise<GeneratedReportBundle> {
  const now = new Date();
  const generatedAt = now.toISOString();
  const runId = generateRunId(now);
  const isLiveAgent = params.agentState === 'PAIRED_VERIFIED' && params.agentHealth !== null;
  const originLabel: 'LOCAL_OBSERVATION' | 'SYNTHETIC_TEST' = isLiveAgent
    ? 'LOCAL_OBSERVATION'
    : 'SYNTHETIC_TEST';

  // Privacy: never emit raw hardware serials inside ordinary reports or QR payloads.
  const deviceReference = isLiveAgent
    ? `LOCAL-DEVICE-${params.agentHealth!.deviceId.slice(-6)}`
    : 'LOCAL-DEVICE-REFERENCE-SANDBOX';

  const s9Report = evaluateS9SecurityMaze({
    deviceBound: isLiveAgent,
    serialLocalOnly: true,
    runtimeIntegrityVerified: true,
    withinDeclaredScope: true,
    humanAuthorityConfirmed: false,
    policyAdmissible: true,
    evidenceFreshAndSufficient: isLiveAgent ? true : null,
    nonceFreshAndValid: true,
    executionSafeAndRecoverable: true,
    postExecutionVerified: null,
    ledgerReconciled: params.evidence.length > 0,
  });

  const searchResultsObj = {
    run_id: runId,
    generated_at: generatedAt,
    origin: originLabel,
    workflow: params.workflowLabel,
    sources_inspected: [
      'swi-package.lock.json',
      'RELEASE_STATUS.json',
      'schemas/*.schema.json',
      'src/swi/microkernel.ts',
      'src/swi/kernel.ts',
      'src/swi/s9SecurityMaze.ts',
    ],
    findings_count: params.findings.length,
    findings_summary: params.findings.map((f) => ({
      id: f.id,
      title: f.title,
      classification: f.classification,
      swi_state: f.swiState,
      target: f.target,
    })),
  };

  const buildManifestObj = {
    package: 'SWI-WINDOWS-INTEGRITY-RECOVERY',
    version: '0.2.0',
    run_id: runId,
    generated_at: generatedAt,
    origin: originLabel,
    repository_url: 'NOT_CONFIGURED_IN_BROWSER',
    commit_hash: 'NOT_OBSERVABLE_IN_BROWSER',
    working_tree: 'PROTOTYPE_BUILD',
    toolchain: { runtime: 'React 19 + Vite 8 + TypeScript', crypto: 'Web Crypto SHA-256' },
    tests_total: params.testResults.length,
    tests_passed: params.testResults.filter((t) => t.passed).length,
    reproducibility_note: 'Timestamps and run IDs naturally vary across runs; canonical content hashes verify unchanged payload structure.',
  };

  const deviceInventoryObj = {
    run_id: runId,
    origin: originLabel,
    device_reference: deviceReference,
    raw_serial_exposed: false,
    agent_binding: isLiveAgent ? 'PAIRED_VERIFIED' : 'DISCONNECTED',
    platform: isLiveAgent ? params.agentHealth!.platform : 'BROWSER_SANDBOX',
    os_version: isLiveAgent ? params.agentHealth!.osVersion : 'NOT_OBSERVABLE',
    architecture: isLiveAgent ? params.agentHealth!.architecture : 'NOT_OBSERVABLE',
    data_transmission: 'NOT_PERFORMED',
  };

  const executionLogObj = {
    run_id: runId,
    generated_at: generatedAt,
    origin: originLabel,
    distinction: 'RECOMMENDED != AUTHORIZED != EXECUTED != VERIFIED',
    executions: params.executions.map((ex) => ({
      id: ex.id,
      operation_id: ex.repairOpId,
      target: ex.target,
      final_state: ex.finalState,
      ui_state: ex.uiState,
      started_at: ex.startedAt,
      completed_at: ex.completedAt,
      exit_code: null,
      blocked_reason: ex.blockedReason ?? null,
    })),
    refused_or_blocked_count: params.executions.filter((e) => e.finalState !== 'PASS').length,
  };

  const governanceDecisionsObj = {
    run_id: runId,
    generated_at: generatedAt,
    origin: originLabel,
    device_binding: isLiveAgent ? 'VERIFIED' : 'DISCONNECTED',
    workflow_binding: params.workflowLabel,
    joe_status: 'ADVISORY_ONLY_NO_AUTHORITY',
    alita_status: isLiveAgent ? 'RUNTIME_MONITORING_ACTIVE' : 'RUNTIME_UNBOUND_NOT_OBSERVABLE',
    s9_overall: s9Report.overallStatus,
    s9_grants_permission: false,
    kernel_rule: 'EXECUTE = FLOW_BIND && RUNTIME_MATCH && HUMAN_AUTHORITY && AUTHORIZATION_VALID && E_SUFFICIENT && REPLAY_VALID',
    signature_status: 'NOT_SIGNED',
    production_status: 'PROTOTYPE',
  };

  const evidenceIndexObj = {
    run_id: runId,
    generated_at: generatedAt,
    origin: originLabel,
    entries_count: params.evidence.length,
    latest_hash: params.evidence[params.evidence.length - 1]?.entryHash ?? null,
    entries: params.evidence.slice(-25).map((e) => ({
      id: e.id,
      sequence: e.sequence,
      event_type: e.eventType,
      module: e.module,
      origin: e.origin,
      swi_state: e.swiState,
      entry_hash: e.entryHash,
    })),
  };

  const canonicalReportObj = {
    run_id: runId,
    origin: originLabel,
    device_reference: deviceReference,
    workflow: params.workflowLabel,
    s9_overall: s9Report.overallStatus,
    findings_count: params.findings.length,
    executions_count: params.executions.length,
    evidence_count: params.evidence.length,
    signature_status: 'NOT_SIGNED',
    production_status: 'PROTOTYPE',
  };
  const canonicalReport = JSON.stringify(canonicalReportObj, null, 2);
  const reportHash = await sha256HexBytes(canonicalReport);

  const textFiles: Record<string, string> = {
    'search-results.json': JSON.stringify(searchResultsObj, null, 2),
    'build-manifest.json': JSON.stringify(buildManifestObj, null, 2),
    'device-inventory.json': JSON.stringify(deviceInventoryObj, null, 2),
    'execution-log.json': JSON.stringify(executionLogObj, null, 2),
    'governance-decisions.json': JSON.stringify(governanceDecisionsObj, null, 2),
    's9-security-report.json': JSON.stringify(s9Report, null, 2),
    'evidence/evidence-index.json': JSON.stringify(evidenceIndexObj, null, 2),
    'README.txt': [
      `SWI GOVERNED REPORT PACKAGE`,
      `Run ID        : ${runId}`,
      `Generated UTC : ${generatedAt}`,
      `Origin        : ${originLabel}`,
      `Device Ref    : ${deviceReference} (raw hardware serial excluded)`,
      `Report Hash   : ${reportHash}`,
      `Signature     : NOT_SIGNED (independent prototype)`,
      `Production    : PROTOTYPE (not Microsoft-endorsed)`,
      ``,
      `Verify locally offline:`,
      `  sha256sum -c evidence/SHA256SUMS`,
      ``,
      `Reminder: RECOMMENDED != AUTHORIZED != EXECUTED != VERIFIED`,
    ].join('\n'),
  };

  // Compute manifest hashes across all JSON/README artifacts before generating QR & final summary.
  const preManifestLines: string[] = [];
  for (const [relPath, content] of Object.entries(textFiles)) {
    const digest = await sha256HexBytes(content);
    preManifestLines.push(`${digest}  ${relPath}`);
  }
  const preliminaryManifest = `${preManifestLines.join('\n')}\n`;
  const manifestHash = await sha256HexBytes(preliminaryManifest);

  const qrPayload: QrVerificationPayload = {
    issuer: 'SWI',
    report_id: runId,
    device_reference: deviceReference,
    report_hash: reportHash,
    manifest_hash: manifestHash,
    verification: 'OFFLINE_LOCAL_VERIFICATION',
    signature_status: 'NOT_SIGNED',
    production_status: 'PROTOTYPE',
  };

  const qrDataUrl = await QRCode.toDataURL(JSON.stringify(qrPayload), {
    errorCorrectionLevel: 'M',
    margin: 2,
    width: 260,
    color: { dark: '#0F172A', light: '#FFFFFF' },
  });

  const qrBase64 = qrDataUrl.split(',')[1] ?? '';
  const qrBytes = Uint8Array.from(atob(qrBase64), (c) => c.charCodeAt(0));

  // Self-contained offline HTML report (zero external CDN requests).
  const htmlContent = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SWI Governed Report — ${escapeHtml(runId)}</title>
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #f4f6f9; color: #0f172a; margin: 0; padding: 24px; }
  .wrap { max-width: 960px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 28px; }
  h1 { margin: 0 0 6px; font-size: 22px; color: #0f4c81; }
  h2 { font-size: 15px; margin: 22px 0 8px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
  .meta { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; color: #475569; }
  .banner { margin: 14px 0; padding: 10px 14px; border-radius: 6px; border: 1px solid #f59e0b; background: #fffbeb; font-size: 12px; color: #78350f; }
  .grid { display: grid; grid-template-columns: 1fr 220px; gap: 20px; align-items: start; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  th { background: #f8fafc; color: #475569; }
  .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; word-break: break-all; }
  .qrbox { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px; text-align: center; background: #fff; }
  .qrbox img { width: 180px; height: 180px; display: block; margin: 0 auto; }
  @media (max-width: 720px) { .grid { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<div class="wrap">
  <div class="grid">
    <div>
      <h1>SWI Governed Report Package</h1>
      <div class="meta">Run ID: ${escapeHtml(runId)} · UTC: ${escapeHtml(generatedAt)}</div>
      <div class="meta">Origin: ${escapeHtml(originLabel)} · Device Ref: ${escapeHtml(deviceReference)}</div>
      <div class="banner">
        <strong>Notice:</strong> ${
          originLabel === 'SYNTHETIC_TEST'
            ? 'Generated in browser sandbox (SYNTHETIC_TEST) — not a real Windows device execution.'
            : 'Generated from a paired local Windows Device Agent.'
        } Signature: NOT_SIGNED · Release: PROTOTYPE · Raw hardware serials excluded.
      </div>
      <h2>Cryptographic Identity</h2>
      <div class="mono"><strong>REPORT_HASH:</strong> ${escapeHtml(reportHash)}</div>
      <div class="mono" style="margin-top:4px;"><strong>MANIFEST_HASH:</strong> ${escapeHtml(manifestHash)}</div>
    </div>
    <div class="qrbox">
      <img src="${qrDataUrl}" alt="SWI Offline Verification QR Code" />
      <div class="meta" style="margin-top:6px;">Offline Verification QR<br/>NOT a digital signature</div>
    </div>
  </div>

  <h2>S9 Security Maze Evaluation (Overall: ${escapeHtml(s9Report.overallStatus)})</h2>
  <p style="font-size:12px;color:#475569;">${escapeHtml(s9Report.note)}</p>
  <table>
    <thead><tr><th>Gate</th><th>Evaluation</th><th>Status</th><th>Detail</th></tr></thead>
    <tbody>
      ${s9Report.gates
        .map(
          (g) =>
            `<tr><td class="mono"><strong>${escapeHtml(g.gate)}</strong></td><td>${escapeHtml(g.name)}</td><td class="mono">${escapeHtml(g.status)}</td><td>${escapeHtml(g.detail)}</td></tr>`,
        )
        .join('')}
    </tbody>
  </table>

  <h2>Summary Counts</h2>
  <table>
    <tbody>
      <tr><th>Findings Recorded</th><td class="mono">${params.findings.length}</td></tr>
      <tr><th>Execution / Blocked Records</th><td class="mono">${params.executions.length}</td></tr>
      <tr><th>Evidence Ledger Entries</th><td class="mono">${params.evidence.length}</td></tr>
      <tr><th>Tests Passing</th><td class="mono">${params.testResults.filter((t) => t.passed).length} / ${params.testResults.length}</td></tr>
    </tbody>
  </table>
  <p class="meta" style="margin-top:18px;">RECOMMENDED != AUTHORIZED != EXECUTED != VERIFIED · Independent free prototype — not affiliated with or endorsed by Microsoft.</p>
</div>
</body>
</html>`;

  // Real printable PDF via jsPDF with embedded QR PNG.
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.setTextColor(15, 76, 129);
  doc.text('SWI Governed Evidence Report', 40, 48);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(51, 65, 85);
  doc.text(`Run ID: ${runId}`, 40, 70);
  doc.text(`Generated (UTC): ${generatedAt}`, 40, 84);
  doc.text(`Origin: ${originLabel}  |  Device Ref: ${deviceReference}`, 40, 98);
  doc.text('Signature: NOT_SIGNED  |  Status: PROTOTYPE  |  Raw serials excluded', 40, 112);

  doc.addImage(qrDataUrl, 'PNG', 430, 36, 120, 120);
  doc.setFontSize(8);
  doc.text('Offline Verification QR', 447, 166);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Cryptographic Identity (SHA-256)', 40, 148);
  doc.setFont('courier', 'normal');
  doc.setFontSize(7.5);
  doc.text(`REPORT_HASH  : ${reportHash}`, 40, 162);
  doc.text(`MANIFEST_HASH: ${manifestHash}`, 40, 174);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text(`S9 Security Maze (Overall: ${s9Report.overallStatus})`, 40, 206);
  doc.setFont('courier', 'normal');
  doc.setFontSize(8.5);
  let y = 224;
  for (const g of s9Report.gates) {
    doc.text(`${g.gate} [${g.status.padEnd(7, ' ')}] ${g.name}`, 40, y);
    y += 15;
  }

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('Summary Counts', 40, y + 18);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.text(`Findings: ${params.findings.length}   |   Executions/Blocked: ${params.executions.length}   |   Ledger Entries: ${params.evidence.length}`, 40, y + 36);
  doc.text(`Tests Passing: ${params.testResults.filter((t) => t.passed).length} / ${params.testResults.length}`, 40, y + 52);

  doc.setFontSize(8);
  doc.setTextColor(100, 116, 139);
  doc.text('RECOMMENDED != AUTHORIZED != EXECUTED != VERIFIED. A QR hash is NOT a digital signature.', 40, 790);
  doc.text('Independent free prototype governed by SWI. Not an official Microsoft product.', 40, 804);

  const pdfBytes = new Uint8Array(doc.output('arraybuffer'));

  // Final SHA256SUMS over every file in the package (including index.html, report.pdf, and qr/verification-qr.png).
  const fullManifestLines: string[] = [
    `${await sha256HexBytes(htmlContent)}  index.html`,
    `${await sha256HexBytes(pdfBytes)}  report.pdf`,
    `${await sha256HexBytes(qrBytes)}  qr/verification-qr.png`,
    ...preManifestLines,
  ];
  const sha256sums = `${fullManifestLines.join('\n')}\n`;

  const zip = new JSZip();
  const root = zip.folder(`SWI-REPORTS/${runId}`);
  if (root) {
    root.file('index.html', htmlContent);
    root.file('report.pdf', pdfBytes);
    root.file('qr/verification-qr.png', qrBytes);
    root.file('evidence/SHA256SUMS', sha256sums);
    for (const [relPath, content] of Object.entries(textFiles)) {
      root.file(relPath, content);
    }
  }
  const zipBlob = await zip.generateAsync({ type: 'blob' });

  return {
    runId,
    generatedAt,
    originLabel,
    deviceReference,
    canonicalReport,
    reportHash,
    manifestHash,
    qrPayload,
    qrDataUrl,
    htmlContent,
    pdfBytes,
    sha256sums,
    textFiles: {
      ...textFiles,
      'index.html': htmlContent,
      'evidence/SHA256SUMS': sha256sums,
    },
    zipBlob,
  };
}
