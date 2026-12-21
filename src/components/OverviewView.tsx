import { INITIAL_RELEASE_STATUSES, VALIDATION_PHASES } from '@/src/data/policies';
import { StatusLabel } from '@/src/components/StatusLabel';
import { aggregatePrecedence } from '@/src/engine/governance';
import type {
  AuthorizationToken,
  DeviceBaseline,
  RepairExecutionRecord,
  SecurityFinding,
  SwiPrecedenceInput,
  TestCaseResult,
} from '@/src/types/swi';

interface OverviewViewProps {
  device: DeviceBaseline;
  findings: SecurityFinding[];
  tokens: AuthorizationToken[];
  executions: RepairExecutionRecord[];
  testResults: TestCaseResult[];
}

export function OverviewView({ device, findings, tokens, executions, testResults }: OverviewViewProps) {
  const awaitingReview = findings.filter((f) => f.uiState === 'NEEDS_REVIEW').length;
  const confirmed = findings.filter((f) => f.classification === 'CONFIRMED' && f.uiState !== 'VERIFIED').length;
  const proposedRepairs = findings.filter((f) => f.recommendedRepairOpId && f.uiState !== 'VERIFIED').length;
  const authorizedOps = tokens.filter((t) => !t.used && t.expiresAt > Date.now()).length;
  const verifiedOps = executions.filter((e) => e.uiState === 'VERIFIED').length;
  const unresolved = findings.filter((f) => f.swiState === 'UNKNOWN' || f.swiState === 'HOLD' || f.swiState === 'PENDING').length;

  const precedenceInputs: SwiPrecedenceInput[] = findings.map((f) => {
    if (f.swiState === 'FAIL' || f.swiState === 'REFUSE') return 'FAIL';
    if (f.swiState === 'UNKNOWN') return 'UNKNOWN';
    if (f.swiState === 'PENDING' || f.swiState === 'HOLD') return 'PENDING';
    return 'PASS';
  });
  const overallState = aggregatePrecedence(precedenceInputs);

  const allTestsPassed = testResults.length === 36 && testResults.every((t) => t.passed);
  const releaseStatuses = INITIAL_RELEASE_STATUSES.map((item) => {
    if (item.key === 'TESTS_PASS' && testResults.length === 36) {
      return {
        ...item,
        status: allTestsPassed ? ('YES' as const) : ('NO' as const),
        basis: `${testResults.filter((t) => t.passed).length}/36 deterministic local tests passed.`,
      };
    }
    return item;
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">Security Overview</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Honest governance assessment of {device.hostname} ({device.edition} {device.version}, build {device.build}) — origin: {device.evidenceOrigin}.
        </p>
      </div>

      <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
          <div>
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Aggregate SWI Posture (Precedence: MALFORMED/FAIL &gt; UNKNOWN &gt; PENDING &gt; PASS)
            </div>
            <div className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">
              {overallState === 'PASS'
                ? 'No open findings in current snapshot'
                : 'Open review items remain — never report healthy merely after scan completion'}
            </div>
          </div>
          <StatusLabel state={overallState} />
        </div>

        <div className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
          {[
            { label: 'Awaiting review', value: awaitingReview },
            { label: 'Confirmed issues', value: confirmed },
            { label: 'Proposed repairs', value: proposedRepairs },
            { label: 'Active approvals', value: authorizedOps },
            { label: 'Verified ops', value: verifiedOps },
            { label: 'Unresolved', value: unresolved },
          ].map((stat) => (
            <div key={stat.label}>
              <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
                {stat.value}
              </div>
              <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{stat.label}</div>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">SWI Governance Layer Boundaries</h2>
        </div>
        <div className="grid divide-y divide-slate-200 sm:grid-cols-5 sm:divide-x sm:divide-y-0 dark:divide-slate-800">
          {[
            { name: 'JOE', role: 'Human authority, consent, scope, and authorization token binding.' },
            { name: 'ALITA', role: 'Hardware and device integrity guardrails; allowlist enforcement.' },
            { name: 'FIREFLY', role: 'Alerts, notifications, routing, and UI updates only. Zero authority.' },
            { name: 'CEK', role: 'Evidence reconciliation, hash chain verification, and audit reports.' },
            { name: 'Advisory AI', role: 'Explanations and draft proposals only. Cannot execute commands.' },
          ].map((m) => (
            <div key={m.name} className="p-4">
              <div className="font-mono text-xs font-bold text-[#0F4C81] dark:text-sky-400">{m.name}</div>
              <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">{m.role}</p>
            </div>
          ))}
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Independent Release Statuses</h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">Each gate is independent; one status never implies another.</p>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {releaseStatuses.map((item) => (
              <div key={item.key} className="flex items-start justify-between gap-4 px-5 py-3 text-xs">
                <div>
                  <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">{item.label}</div>
                  <div className="mt-0.5 text-slate-500 dark:text-slate-400">{item.basis}</div>
                </div>
                <span
                  className={`font-mono font-semibold whitespace-nowrap ${
                    item.status === 'YES'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : item.status === 'PENDING'
                      ? 'text-amber-700 dark:text-amber-400'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {item.status}
                </span>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Staged Validation Checklist (Phase 0–7)</h2>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {VALIDATION_PHASES.map((p) => (
              <div key={p.phase} className="flex items-start justify-between gap-3 px-5 py-3 text-xs">
                <div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    {p.phase} · {p.title}
                  </div>
                  <div className="mt-0.5 text-slate-500 dark:text-slate-400">{p.evidenceNote}</div>
                </div>
                <StatusLabel state={p.status} />
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
