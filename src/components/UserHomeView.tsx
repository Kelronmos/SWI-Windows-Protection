import { AlertTriangle, ArrowRight, FileText, Search, Settings, Wrench } from 'lucide-react';
import { DIAGNOSTIC_MODULES } from '@/src/data/diagnostics';
import type { NavSectionId, SecurityFinding, SwiState } from '@/src/types/swi';

interface UserHomeViewProps {
  findings: SecurityFinding[];
  lastScanAt: string | null;
  isScanning: boolean;
  scanProgress: number;
  scanStatusText: string;
  onScanNow: () => void;
  onNavigate: (section: NavSectionId) => void;
  onOpenRepairForFinding: (finding: SecurityFinding) => void;
  onSwitchToAdvanced: () => void;
}

export function UserHomeView({
  findings,
  lastScanAt,
  isScanning,
  scanProgress,
  scanStatusText,
  onScanNow,
  onNavigate,
  onOpenRepairForFinding,
  onSwitchToAdvanced,
}: UserHomeViewProps) {
  const activeFindings = findings.filter((f) => f.uiState !== 'VERIFIED');
  const confirmedWithRepair = activeFindings.filter(
    (f) => f.classification === 'CONFIRMED' && f.recommendedRepairOpId,
  );
  const needsInvestigation = activeFindings.filter(
    (f) => f.uiState === 'UNKNOWN' || f.swiState === 'UNKNOWN' || f.classification === 'SUSPECTED',
  );
  const priorityFindings = [...confirmedWithRepair, ...needsInvestigation].slice(0, 3);
  const checksCompleted = DIAGNOSTIC_MODULES.filter((m) => m.supportedInPrototype).length;
  const checksUnsupported = DIAGNOSTIC_MODULES.length - checksCompleted;

  const headlineState: SwiState =
    activeFindings.length === 0
      ? 'PASS'
      : confirmedWithRepair.length > 0
      ? 'HOLD'
      : needsInvestigation.length > 0
      ? 'UNKNOWN'
      : 'PENDING';

  const nextRepairFinding = confirmedWithRepair[0] ?? activeFindings.find((f) => f.recommendedRepairOpId) ?? null;

  return (
    <div className="mx-auto max-w-4xl space-y-8 py-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50/80 px-4 py-3 text-xs text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
        <span>
          <strong>Preview Snapshot Only:</strong> No simulated action repairs your real PC, laptop, or phone. Pair the local SWI Multi-Device Agent for real execution.
        </span>
        <button
          type="button"
          onClick={() => onNavigate('agent')}
          className="rounded-md bg-[#0F4C81] px-3 py-1.5 font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
        >
          Open Device Agent (Live)
        </button>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-6 sm:p-8 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-6 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-3">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              SWI Windows Protection · Preview sandbox snapshot — use Device Agent for real hardware
            </p>
            <h1 className="text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              {headlineState === 'PASS'
                ? 'No open items in sandbox snapshot'
                : 'Needs attention'}
            </h1>
            <p className="max-w-xl text-base text-slate-600 dark:text-slate-300">
              {headlineState === 'PASS'
                ? 'All supported checks in this prototype snapshot passed. This does not mean a real computer is invulnerable.'
                : `Your computer has completed its security assessment. ${activeFindings.length} finding(s) need attention, ${confirmedWithRepair.length} confirmed issue has a recommended repair, and ${needsInvestigation.length} item(s) require further investigation.`}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              Last assessment: {lastScanAt ? new Date(lastScanAt).toLocaleString() : 'Not assessed yet'}
            </p>
          </div>

          <div
            className={`flex h-14 w-14 shrink-0 items-center justify-center rounded-lg border ${
              headlineState === 'PASS'
                ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-400'
                : 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900 dark:bg-amber-950/50 dark:text-amber-400'
            }`}
            aria-hidden="true"
          >
            <AlertTriangle className="h-7 w-7" />
          </div>
        </div>

        <div className="mt-8 grid grid-cols-2 gap-6 border-t border-slate-200 pt-6 sm:grid-cols-4 dark:border-slate-800">
          <div>
            <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {checksCompleted}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">Checks completed</div>
          </div>
          <div>
            <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {confirmedWithRepair.length}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">Confirmed repair available</div>
          </div>
          <div>
            <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {needsInvestigation.length}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">Need investigation</div>
          </div>
          <div>
            <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {checksUnsupported}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">Not observable here</div>
          </div>
        </div>

        {isScanning && (
          <div className="mt-6 space-y-2 border-t border-slate-200 pt-5 dark:border-slate-800" aria-live="polite">
            <div className="flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-300">
              <span>{scanStatusText}</span>
              <span className="font-mono tabular-nums">{scanProgress}%</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
              <div
                className="h-full bg-[#0F4C81] transition-all duration-200 dark:bg-sky-500"
                style={{ width: `${scanProgress}%` }}
              />
            </div>
          </div>
        )}
      </div>

      {/* Maximum 4 prominent primary actions on User Mode dashboard */}
      <div className="grid gap-4 sm:grid-cols-2">
        <button
          type="button"
          onClick={onScanNow}
          disabled={isScanning}
          className="flex items-center justify-between rounded-lg bg-[#0F4C81] px-6 py-5 text-left text-white transition-colors hover:bg-[#0c3d68] disabled:opacity-60"
        >
          <div>
            <div className="text-base font-semibold">{isScanning ? 'Scanning...' : 'Scan My PC'}</div>
            <div className="mt-1 text-xs text-sky-100">Run a complete supported diagnosis</div>
          </div>
          <Search className="h-5 w-5 shrink-0" aria-hidden="true" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('reports')}
          className="flex items-center justify-between rounded-lg border border-slate-200 bg-white px-6 py-5 text-left text-slate-900 transition-colors hover:border-slate-300 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-100 dark:hover:bg-slate-800"
        >
          <div>
            <div className="text-base font-semibold">View My Report</div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">Plain-language results and exports</div>
          </div>
          <FileText className="h-5 w-5 shrink-0 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
        </button>

        <button
          type="button"
          onClick={() => {
            if (nextRepairFinding) {
              onOpenRepairForFinding(nextRepairFinding);
            } else {
              onNavigate('reports');
            }
          }}
          className="flex items-center justify-between rounded-lg border border-slate-200 bg-white px-6 py-5 text-left text-slate-900 transition-colors hover:border-slate-300 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-100 dark:hover:bg-slate-800"
        >
          <div>
            <div className="text-base font-semibold">Fix Approved Issues</div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {nextRepairFinding
                ? 'Review and approve the recommended fix'
                : 'No repairs waiting for approval'}
            </div>
          </div>
          <Wrench className="h-5 w-5 shrink-0 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('settings')}
          className="flex items-center justify-between rounded-lg border border-slate-200 bg-white px-6 py-5 text-left text-slate-900 transition-colors hover:border-slate-300 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-100 dark:hover:bg-slate-800"
        >
          <div>
            <div className="text-base font-semibold">Settings</div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">Privacy, display, and scan schedule</div>
          </div>
          <Settings className="h-5 w-5 shrink-0 text-slate-500 dark:text-slate-400" aria-hidden="true" />
        </button>
      </div>

      {/* Plain-language priority summary */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">What needs attention</h2>
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="inline-flex items-center gap-1 text-xs font-semibold text-[#0F4C81] hover:underline dark:text-sky-400"
          >
            See all {activeFindings.length} items
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {priorityFindings.length === 0 ? (
            <div className="px-6 py-6 text-sm text-slate-600 dark:text-slate-400">
              No urgent items waiting. You can still review the full report or run a new diagnosis anytime.
            </div>
          ) : (
            priorityFindings.map((finding) => (
              <div key={finding.id} className="flex flex-col gap-3 px-6 py-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="space-y-1">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {finding.classification === 'CONFIRMED'
                      ? 'Confirmed issue · Action recommended'
                      : 'Suspected / unverified · Investigation required'}
                  </div>
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">{finding.title}</div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">{finding.summary}</p>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    finding.recommendedRepairOpId ? onOpenRepairForFinding(finding) : onNavigate('reports')
                  }
                  className="self-start rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0 sm:self-center dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
                >
                  {finding.recommendedRepairOpId ? 'Review fix' : 'View details'}
                </button>
              </div>
            ))
          )}
        </div>
      </section>

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
        <span>Independent free prototype governed by SWI. Not an official Microsoft product. No automatic repairs run without your approval.</span>
        <button
          type="button"
          onClick={onSwitchToAdvanced}
          className="font-semibold text-[#0F4C81] hover:underline whitespace-nowrap shrink-0 dark:text-sky-400"
        >
          Open Advanced tools
        </button>
      </div>
    </div>
  );
}
