import { RotateCcw } from 'lucide-react';
import { StatusLabel } from '@/src/components/StatusLabel';
import type { RecoverySnapshot } from '@/src/types/swi';

interface RecoveryViewProps {
  snapshots: RecoverySnapshot[];
  onTriggerRestore: (snapshot: RecoverySnapshot) => void;
}

export function RecoveryView({ snapshots, onTriggerRestore }: RecoveryViewProps) {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">Windows Recovery &amp; Rollback</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Explicitly distinguishes operations that support automated snapshot rollback from changes that require manual Windows Recovery Environment (WinRE) or offline backup restoration.
        </p>
      </div>

      <div className="space-y-4">
        {snapshots.map((snap) => (
          <article
            key={snap.id}
            className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900"
          >
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <div className="font-mono text-[11px] text-slate-500">
                  {snap.id} · Captured {new Date(snap.createdAt).toLocaleString()}
                </div>
                <h2 className="mt-1 text-sm font-bold text-slate-900 dark:text-slate-100">{snap.label}</h2>
              </div>
              <StatusLabel state={snap.rollbackSupported ? 'PASS' : 'HOLD'} />
            </div>

            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <div>
                <div className="font-medium text-slate-500">Scope</div>
                <div className="mt-0.5 font-mono text-slate-800 dark:text-slate-200">{snap.scope}</div>
              </div>
              <div>
                <div className="font-medium text-slate-500">Integrity Hash (SHA-256)</div>
                <div className="mt-0.5 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                  {snap.integrityHash.slice(0, 24)}…
                </div>
              </div>
              <div className="sm:col-span-2">
                <div className="font-medium text-slate-500">Prior State Summary</div>
                <div className="mt-0.5 text-slate-700 dark:text-slate-300">{snap.previousStateSummary}</div>
              </div>
            </div>

            <div className="mt-4">
              <div className="font-semibold text-slate-800 dark:text-slate-200">Step-by-step recovery guidance</div>
              <ol className="mt-1.5 list-decimal space-y-1 pl-5 text-slate-600 dark:text-slate-400">
                {snap.restoreSteps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            </div>

            <div className="mt-4 flex items-center justify-between border-t border-slate-200 pt-3 dark:border-slate-800">
              <span className="text-slate-500">
                Automated rollback: {snap.rollbackSupported ? 'SUPPORTED (requires approval token)' : 'UNSUPPORTED — manual Windows recovery only'}
              </span>
              {snap.rollbackSupported && (
                <button
                  type="button"
                  onClick={() => onTriggerRestore(snap)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-3.5 py-1.5 font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Preview Rollback
                </button>
              )}
            </div>
          </article>
        ))}
      </div>
    </div>
  );
}
