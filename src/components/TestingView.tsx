import { useState } from 'react';
import { Play } from 'lucide-react';
import { ALL_TESTS } from '@/src/engine/testSuite';
import { StatusLabel } from '@/src/components/StatusLabel';
import type { TestCaseResult } from '@/src/types/swi';

interface TestingViewProps {
  results: TestCaseResult[];
  lastRunAt: string | null;
  onRunAll: () => Promise<TestCaseResult[]>;
  onRunSingle: (id: string) => Promise<TestCaseResult | null>;
}

export function TestingView({ results, lastRunAt, onRunAll, onRunSingle }: TestingViewProps) {
  const [running, setRunning] = useState(false);
  const [filter, setFilter] = useState<'ALL' | 'PASSED' | 'FAILED'>('ALL');
  const resultMap = new Map(results.map((r) => [r.id, r]));

  const passedCount = results.filter((r) => r.passed).length;
  const failedCount = results.filter((r) => !r.passed).length;

  const handleRunAll = async () => {
    setRunning(true);
    try {
      await onRunAll();
    } finally {
      setRunning(false);
    }
  };

  const rows = ALL_TESTS.filter((def) => {
    const r = resultMap.get(def.id);
    if (filter === 'PASSED') return r?.passed === true;
    if (filter === 'FAILED') return r?.passed === false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            Automated Verification Suite ({ALL_TESTS.length} Tests)
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Executes real deterministic assertions against the SWI governance, authorization, replay, evidence hash-chain, repair, AI guardrail, multi-domain isolation, IP attribution, and admin-boundary functions.
          </p>
        </div>
        <button
          type="button"
          onClick={handleRunAll}
          disabled={running}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-60 whitespace-nowrap"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          {running ? 'Running Tests...' : `Run All ${ALL_TESTS.length} Tests`}
        </button>
      </div>

      <section className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 bg-white px-5 py-4 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center gap-6">
          <div>
            <span className="font-mono text-lg font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {results.length}/{ALL_TESTS.length}
            </span>
            <span className="ml-2 text-slate-500">executed</span>
          </div>
          <div>
            <span className="font-mono text-lg font-bold tabular-nums text-emerald-700 dark:text-emerald-400">
              {passedCount}
            </span>
            <span className="ml-2 text-slate-500">passed</span>
          </div>
          <div>
            <span className="font-mono text-lg font-bold tabular-nums text-red-700 dark:text-red-400">
              {failedCount}
            </span>
            <span className="ml-2 text-slate-500">failed</span>
          </div>
          {lastRunAt && (
            <div className="font-mono text-slate-500 tabular-nums">Last run: {new Date(lastRunAt).toLocaleTimeString()}</div>
          )}
        </div>

        <div className="flex items-center gap-1">
          {(['ALL', 'PASSED', 'FAILED'] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className={`rounded-md px-2.5 py-1 text-xs font-semibold ${
                filter === f
                  ? 'bg-[#0F4C81] text-white'
                  : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
              }`}
            >
              {f}
            </button>
          ))}
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5 font-medium">ID</th>
                <th className="px-4 py-2.5 font-medium">Test &amp; Expected Behavior</th>
                <th className="px-4 py-2.5 font-medium">Actual Output</th>
                <th className="px-4 py-2.5 font-medium">Result</th>
                <th className="px-4 py-2.5 font-medium text-right">Run</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {rows.map((def) => {
                const res = resultMap.get(def.id);
                return (
                  <tr key={def.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                    <td className="px-4 py-3 font-mono font-semibold text-slate-900 dark:text-slate-100">
                      <div>{def.id}</div>
                      <div className="text-[10px] font-normal text-slate-400">{def.category}</div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">{def.name}</div>
                      <div className="mt-0.5 text-slate-500">{def.expectedOutcome}</div>
                    </td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                      {res ? (
                        <div>
                          <div>{res.actualOutcome}</div>
                          <div className="mt-0.5 font-mono text-[10px] text-slate-400 tabular-nums">
                            {res.durationMs} ms
                          </div>
                        </div>
                      ) : (
                        <span className="text-slate-400">Not run yet</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {res ? (
                        <StatusLabel state={res.passed ? 'PASS' : 'FAIL'} />
                      ) : (
                        <StatusLabel state="NOT_ASSESSED" />
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => void onRunSingle(def.id)}
                        className="rounded-md border border-slate-300 bg-white px-2.5 py-1 font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                      >
                        Run
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
