import { CheckCircle2, ShieldAlert } from 'lucide-react';
import { StatusLabel } from '@/src/components/StatusLabel';
import type { EvidenceEntry, LedgerVerificationResult } from '@/src/types/swi';

interface EvidenceLedgerViewProps {
  evidence: EvidenceEntry[];
  verification: LedgerVerificationResult | null;
  onVerify: () => void;
  onSimulateTamper: () => void;
}

export function EvidenceLedgerView({ evidence, verification, onVerify, onSimulateTamper }: EvidenceLedgerViewProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">Evidence Ledger (SHA-256 Chain)</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Local tamper-evident chain recording discovery snapshots, policy checks, approvals, blocked operations, and test runs.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onSimulateTamper}
            className="rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            Simulate Tamper
          </button>
          <button
            type="button"
            onClick={onVerify}
            className="rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
          >
            Verify SHA-256 Chain
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-amber-200 bg-amber-50/60 p-4 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
        <strong>Epistemic limitation:</strong> A verified SHA-256 hash chain detects accidental or post-hoc modification inside this local ledger. It does <strong>not</strong> prove that an underlying observation was truthful, nor does it replace external hardware attestation. Entries distinguish <span className="font-mono">SIMULATED_SNAPSHOT</span>, <span className="font-mono">LOCAL_OBSERVATION</span>, <span className="font-mono">USER_SUPPLIED</span>, and <span className="font-mono">EXTERNALLY_VERIFIED</span>.
      </div>

      {verification && (
        <div
          className={`flex items-start gap-3 rounded-lg border p-4 text-xs ${
            verification.verified
              ? 'border-emerald-200 bg-emerald-50/60 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
              : 'border-red-200 bg-red-50/60 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200'
          }`}
          role="status"
        >
          {verification.verified ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          ) : (
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          )}
          <div>
            <div className="font-semibold">
              {verification.verified ? 'Chain Integrity Verified' : 'Integrity Verification FAILED'}
            </div>
            <p className="mt-0.5">{verification.reason}</p>
          </div>
        </div>
      )}

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5 font-medium"># / ID</th>
                <th className="px-4 py-2.5 font-medium">Event / Origin</th>
                <th className="px-4 py-2.5 font-medium">Summary</th>
                <th className="px-4 py-2.5 font-medium">State</th>
                <th className="px-4 py-2.5 font-medium">Entry Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {evidence.map((e) => (
                <tr key={`${e.id}-${e.sequence}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td className="px-4 py-3 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    <div className="font-semibold">#{e.sequence}</div>
                    <div className="text-[10px] text-slate-400">{e.id}</div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-mono text-[11px] font-semibold text-slate-900 dark:text-slate-100">
                      {e.eventType}
                    </div>
                    <div className="text-[10px] text-slate-500">{e.module} · {e.origin}</div>
                    <div className="font-mono text-[10px] text-slate-400 tabular-nums">
                      {new Date(e.timestamp).toLocaleString()}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-slate-700 dark:text-slate-300">{e.summary}</td>
                  <td className="px-4 py-3">
                    <StatusLabel state={e.swiState} />
                  </td>
                  <td className="px-4 py-3 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                    <div>{e.entryHash.slice(0, 14)}…</div>
                    <div className="text-slate-400">prev: {e.prevHash.slice(0, 8)}…</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
