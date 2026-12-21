import { useState } from 'react';
import {
  CheckCircle2,
  Download,
  FileSearch,
  Fingerprint,
  Hash,
  Layers,
  Shield,
} from 'lucide-react';
import { triggerBlobDownload } from '@/src/engine/crypto';
import {
  evaluateS9SecurityMaze,
  PC_UPDATE_WORKFLOW_STEPS,
  SWI_INTEGRITY_FRAMEWORK,
  type S9GateStatus,
} from '@/src/swi/s9SecurityMaze';
import type { AgentConnectionState, EvidenceEntry, LedgerVerificationResult } from '@/src/types/swi';

interface S9EvidenceViewProps {
  agentState: AgentConnectionState;
  evidence: EvidenceEntry[];
  ledgerVerification: LedgerVerificationResult | null;
  onVerifyLedger: () => void;
  onOpenAgentPairing: () => void;
  onOpenEvidenceLedger: () => void;
}

function gateBadgeStyle(status: S9GateStatus): string {
  switch (status) {
    case 'PASS':
      return 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200';
    case 'FAIL':
      return 'border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200';
    case 'UNKNOWN':
      return 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200';
    default:
      return 'border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300';
  }
}

export function S9EvidenceView({
  agentState,
  evidence,
  ledgerVerification,
  onVerifyLedger,
  onOpenAgentPairing,
  onOpenEvidenceLedger,
}: S9EvidenceViewProps) {
  const isPaired = agentState === 'PAIRED_VERIFIED';

  const [simRuntimeOk, setSimRuntimeOk] = useState(true);
  const [simWithinScope, setSimWithinScope] = useState(true);
  const [simHumanAuth, setSimHumanAuth] = useState(false);
  const [simPolicyState, setSimPolicyState] = useState<'mapped' | 'unmapped' | 'conflict'>('mapped');
  const [simEvidenceState, setSimEvidenceState] = useState<'fresh' | 'stale' | 'unknown'>('unknown');
  const [simNonceValid, setSimNonceValid] = useState(true);
  const [simSafeRecoverable, setSimSafeRecoverable] = useState(true);
  const [simPostVerified, setSimPostVerified] = useState<'pending' | 'verified' | 'failed'>('pending');

  const evaluation = evaluateS9SecurityMaze({
    deviceBound: isPaired,
    serialLocalOnly: true,
    runtimeIntegrityVerified: simRuntimeOk,
    withinDeclaredScope: simWithinScope,
    humanAuthorityConfirmed: simHumanAuth,
    policyAdmissible: simPolicyState === 'mapped' ? true : simPolicyState === 'conflict' ? false : null,
    evidenceFreshAndSufficient: simEvidenceState === 'fresh' ? true : simEvidenceState === 'stale' ? false : null,
    nonceFreshAndValid: simNonceValid,
    executionSafeAndRecoverable: simSafeRecoverable,
    postExecutionVerified: simPostVerified === 'verified' ? true : simPostVerified === 'failed' ? false : null,
    ledgerReconciled: Boolean(ledgerVerification?.verified),
  });

  const handleDownloadFramework = () => {
    triggerBlobDownload(
      new Blob([JSON.stringify(SWI_INTEGRITY_FRAMEWORK, null, 2)], { type: 'application/json' }),
      'swi-integrity-framework.json',
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            LOG, HASH, SERIAL, LEDGER &amp; S9 Security Maze
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Mandatory integrity, evidence, and nine-layer authorization framework sitting between requests and local Windows execution.
          </p>
        </div>
        <button
          type="button"
          onClick={handleDownloadFramework}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          Download Framework JSON
        </button>
      </div>

      {/* Four Mandatory Evidence Components */}
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
        {[
          {
            title: 'LOG',
            Icon: FileSearch,
            desc: 'Append-only record of who requested an operation, what happened, when, and result.',
            rule: 'Distinguishes observation, recommendation, approval, execution & verification.',
          },
          {
            title: 'HASH',
            Icon: Hash,
            desc: 'SHA-256 digests for files, packages, evidence records, and ledger chain links.',
            rule: 'Proves integrity relative to hashed content—not truthfulness of inputs.',
          },
          {
            title: 'SERIAL',
            Icon: Fingerprint,
            desc: 'Local-only device and hardware component identity tracking for binding.',
            rule: 'human_identity_inference = false. Serials remain local by default.',
          },
          {
            title: 'LEDGER',
            Icon: Layers,
            desc: `${evidence.length} chained record(s). Formula: H_n = SHA256(H_{n-1} || E_n).`,
            rule: 'Never silently rewritten; corrections append new linked records.',
          },
        ].map(({ title, Icon, desc, rule }) => (
          <div key={title} className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-2 font-mono font-bold text-[#0F4C81] dark:text-sky-400">
              <Icon className="h-4 w-4" aria-hidden="true" />
              <span>{title}</span>
            </div>
            <p className="mt-2 text-slate-700 dark:text-slate-300">{desc}</p>
            <p className="mt-1.5 text-[11px] text-slate-500">{rule}</p>
          </div>
        ))}
      </section>

      {/* Live Ledger Verification Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-5 py-3.5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div>
          <span className="font-semibold text-slate-900 dark:text-slate-100">Hash Chain Status: </span>
          <span className="font-mono text-slate-600 dark:text-slate-400">
            {ledgerVerification
              ? `${ledgerVerification.verified ? 'VERIFIED' : 'BROKEN'} (${ledgerVerification.checkedCount} entries)`
              : 'Not verified yet in this session'}
          </span>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={onVerifyLedger}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
          >
            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
            Verify SHA-256 Chain
          </button>
          <button
            type="button"
            onClick={onOpenEvidenceLedger}
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
          >
            Open Ledger
          </button>
        </div>
      </div>

      {/* Interactive S9 Security Maze */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                S9 Security Maze Evaluator (Proposed S1–S9)
              </h2>
              <p className="text-slate-500">
                S1 reads real agent pairing ({isPaired ? 'PAIRED' : 'DISCONNECTED'}). Passing S9 does NOT independently grant execution permission.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className={`rounded border px-2.5 py-1 font-mono text-[11px] font-bold ${gateBadgeStyle(evaluation.overallStatus)}`}>
              OVERALL: {evaluation.overallStatus}
            </span>
            {!isPaired && (
              <button
                type="button"
                onClick={onOpenAgentPairing}
                className="rounded-md bg-[#0F4C81] px-2.5 py-1 font-semibold text-white hover:bg-[#0c3d68]"
              >
                Pair Agent
              </button>
            )}
          </div>
        </div>

        {/* Evaluator Controls */}
        <div className="mt-4 grid gap-3 rounded-md border border-slate-200 bg-slate-50 p-3.5 sm:grid-cols-2 lg:grid-cols-4 dark:border-slate-800 dark:bg-slate-950">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={simRuntimeOk} onChange={(e) => setSimRuntimeOk(e.target.checked)} />
            <span>S2 Runtime attested</span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={simWithinScope} onChange={(e) => setSimWithinScope(e.target.checked)} />
            <span>S3 Within declared scope</span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={simHumanAuth} onChange={(e) => setSimHumanAuth(e.target.checked)} />
            <span>S4 Human confirmed</span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={simNonceValid} onChange={(e) => setSimNonceValid(e.target.checked)} />
            <span>S7 Nonce fresh &amp; valid</span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={simSafeRecoverable} onChange={(e) => setSimSafeRecoverable(e.target.checked)} />
            <span>S8 Safe &amp; recoverable</span>
          </label>
          <select
            value={simPolicyState}
            onChange={(e) => setSimPolicyState(e.target.value as 'mapped' | 'unmapped' | 'conflict')}
            aria-label="S5 policy state"
            className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="mapped">S5: Mapped &amp; Admissible</option>
            <option value="unmapped">S5: Unmapped (UNKNOWN)</option>
            <option value="conflict">S5: Policy Conflict (FAIL)</option>
          </select>
          <select
            value={simEvidenceState}
            onChange={(e) => setSimEvidenceState(e.target.value as 'fresh' | 'stale' | 'unknown')}
            aria-label="S6 evidence state"
            className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="unknown">S6: Evidence UNKNOWN</option>
            <option value="fresh">S6: Fresh &amp; Sufficient</option>
            <option value="stale">S6: Stale / Missing (FAIL)</option>
          </select>
          <select
            value={simPostVerified}
            onChange={(e) => setSimPostVerified(e.target.value as 'pending' | 'verified' | 'failed')}
            aria-label="S9 post verification state"
            className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="pending">S9: Post-check PENDING</option>
            <option value="verified">S9: Post-check VERIFIED</option>
            <option value="failed">S9: Post-check FAILED</option>
          </select>
        </div>

        {/* 9 Gate Table */}
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="py-2 pr-3 font-medium">Gate</th>
                <th className="py-2 pr-3 font-medium">Evaluation</th>
                <th className="py-2 pr-3 font-medium">Predicate</th>
                <th className="py-2 pr-3 font-medium">Result</th>
                <th className="py-2 font-medium">Counterexample / Limitation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {evaluation.gates.map((g) => (
                <tr key={g.gate}>
                  <td className="py-2.5 pr-3 font-mono font-bold text-[#0F4C81] dark:text-sky-400 whitespace-nowrap">{g.gate}</td>
                  <td className="py-2.5 pr-3">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{g.name}</div>
                    <div className="text-[11px] text-slate-500">{g.detail}</div>
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-[10px] text-slate-600 dark:text-slate-400">{g.predicate}</td>
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${gateBadgeStyle(g.status)}`}>
                      {g.status}
                    </span>
                  </td>
                  <td className="py-2.5 text-[11px] text-slate-500">
                    <div>{g.counterexample}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 8-Step Windows PC Update Workflow */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          SWI PC Maintenance — Official 8-Step Update Workflow
        </h2>
        <p className="mt-1 text-slate-500">
          Respects Windows and organizational administrator authority. No silent Defender changes, UAC bypasses, unsigned drivers, or forced restarts.
        </p>
        <ol className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {PC_UPDATE_WORKFLOW_STEPS.map((step, i) => (
            <li key={i} className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-mono text-[10px] font-bold text-[#0F4C81] dark:text-sky-400">STEP {i + 1}</div>
              <p className="mt-1 text-slate-700 dark:text-slate-300">{step}</p>
            </li>
          ))}
        </ol>
      </section>

      {/* Locked Framework Config JSON */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Locked `swi_integrity_framework` Configuration (v1.0.0)
        </h2>
        <pre className="mt-3 max-h-72 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
          {JSON.stringify(SWI_INTEGRITY_FRAMEWORK, null, 2)}
        </pre>
      </section>
    </div>
  );
}
