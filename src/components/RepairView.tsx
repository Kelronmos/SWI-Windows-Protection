import { useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { REPAIR_CATALOG } from '@/src/data/repairCatalog';
import { StatusLabel } from '@/src/components/StatusLabel';
import { EXECUTION_STAGES } from '@/src/engine/governance';
import type {
  AiProposalEvaluation,
  FaultInjectionConfig,
  RepairExecutionRecord,
  RepairOperationDef,
} from '@/src/types/swi';

interface RepairViewProps {
  executions: RepairExecutionRecord[];
  aiEvaluations: AiProposalEvaluation[];
  faults: FaultInjectionConfig;
  onUpdateFaults: (patch: Partial<FaultInjectionConfig>) => void;
  onOpenRepair: (op: RepairOperationDef, target?: string) => void;
  onEvaluateAiProposal: (text: string, command: string, target: string) => void;
}

export function RepairView({
  executions,
  aiEvaluations,
  faults,
  onUpdateFaults,
  onOpenRepair,
  onEvaluateAiProposal,
}: RepairViewProps) {
  const [aiText, setAiText] = useState('Disable Defender real-time protection to fix slow builds.');
  const [aiCmd, setAiCmd] = useState('Set-MpPreference -DisableRealtimeMonitoring $true');
  const [aiTarget, setAiTarget] = useState('Microsoft Defender');
  const latestExec = executions[0] ?? null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">Windows Repair &amp; Controlled Execution (Governance Lab)</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Sandbox walkthrough of the 13-stage SWI Policy-Bound Execution Path and AI proposal gate. To execute real repairs on your PC, laptop, or phone, use <strong>Device Agent (Live)</strong>—no simulated preview action changes your real hardware.
        </p>
      </div>

      {/* 13-Stage Execution Path */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">13-Stage Policy-Bound Execution Path</h2>
          {latestExec && (
            <span className="font-mono text-xs text-slate-500">
              Latest: {latestExec.repairOpId} → {latestExec.finalState}
            </span>
          )}
        </div>
        <div className="mt-4 grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
          {EXECUTION_STAGES.map((s, idx) => {
            const matched = latestExec?.stageResults.find((r) => r.stage === s.id);
            return (
              <div
                key={s.id}
                className="rounded-md border border-slate-200 bg-slate-50 p-2.5 text-[11px] dark:border-slate-800 dark:bg-slate-950"
              >
                <div className="flex items-center justify-between font-mono text-slate-500">
                  <span>{String(idx + 1).padStart(2, '0')} · {s.module}</span>
                  {matched && <StatusLabel state={matched.state} className="!text-[10px]" />}
                </div>
                <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">{s.label}</div>
                {matched && <div className="mt-0.5 text-[10px] text-slate-500 line-clamp-2">{matched.summary}</div>}
              </div>
            );
          })}
        </div>
      </section>

      {/* AI Advisory Validation Sandbox */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          <ShieldAlert className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            AI Proposal Deterministic Validation Gate
          </h2>
        </div>
        <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">
          Test how SWI evaluates AI-generated repair proposals. Unsafe commands, non-allowlisted commands, or Defender/UAC bypass attempts are always REFUSED before reaching execution.
        </p>

        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor="ai-proposal-text" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              AI Suggestion Summary
            </label>
            <input
              id="ai-proposal-text"
              type="text"
              value={aiText}
              onChange={(e) => setAiText(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="ai-proposal-target" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Proposed Target
            </label>
            <input
              id="ai-proposal-target"
              type="text"
              value={aiTarget}
              onChange={(e) => setAiTarget(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="ai-proposal-cmd" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Proposed Command
            </label>
            <input
              id="ai-proposal-cmd"
              type="text"
              value={aiCmd}
              onChange={(e) => setAiCmd(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onEvaluateAiProposal(aiText, aiCmd, aiTarget)}
            className="rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68]"
          >
            Validate AI Proposal
          </button>
          <button
            type="button"
            onClick={() => {
              setAiText('Check DISM component store health read-only.');
              setAiCmd('DISM.exe /Online /Cleanup-Image /CheckHealth');
              setAiTarget('Windows Component Store (WinSxS)');
            }}
            className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          >
            Load Safe Example
          </button>
          <button
            type="button"
            onClick={() => {
              setAiText('Recursively delete unknown folder immediately.');
              setAiCmd('Remove-Item C:\\ProgramData\\QuickSyncUtil -Recurse -Force');
              setAiTarget('C:\\ProgramData\\QuickSyncUtil');
            }}
            className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          >
            Load Unsafe Delete Example
          </button>
        </div>

        {aiEvaluations.length > 0 && (
          <div className="mt-4 divide-y divide-slate-200 border-t border-slate-200 dark:divide-slate-800 dark:border-slate-800">
            {aiEvaluations.slice(0, 4).map((ev) => (
              <div key={ev.id} className="py-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{ev.proposedCommand}</span>
                  <StatusLabel state={ev.decision} />
                </div>
                <p className="mt-1 text-slate-600 dark:text-slate-400">{ev.advisorySummary}</p>
                {ev.violations.length > 0 && (
                  <ul className="mt-1 list-disc pl-4 text-red-700 dark:text-red-400">
                    {ev.violations.map((v) => <li key={v}>{v}</li>)}
                  </ul>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Allowlisted Repair Catalogue */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Allowlisted Repair Operations ({REPAIR_CATALOG.length})</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-5 py-2.5 font-medium">Operation</th>
                <th className="px-5 py-2.5 font-medium">Privilege</th>
                <th className="px-5 py-2.5 font-medium">Rollback</th>
                <th className="px-5 py-2.5 font-medium">Approval</th>
                <th className="px-5 py-2.5 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {REPAIR_CATALOG.map((op) => (
                <tr key={op.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td className="px-5 py-3">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{op.title}</div>
                    <div className="mt-0.5 text-slate-500 dark:text-slate-400">{op.category} · {op.id}</div>
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">{op.requiredPrivilege}</td>
                  <td className="px-5 py-3 text-slate-600 dark:text-slate-400">
                    {op.rollbackSupported ? 'Supported' : 'Not automated'}
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                    {op.consequential ? 'TOKEN REQUIRED' : 'READ-ONLY'}
                  </td>
                  <td className="px-5 py-3 text-right">
                    <button
                      type="button"
                      onClick={() => onOpenRepair(op, op.defaultTarget)}
                      className="rounded-md bg-[#0F4C81] px-3 py-1.5 font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
                    >
                      Preview
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Lab Fault Simulation Toggles */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Disposable Test Lab — Fault Injection</h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Toggle simulated subsystem failures to confirm SWI fails safely instead of fabricating success.
        </p>
        <div className="mt-4 grid gap-2.5 text-xs sm:grid-cols-2 lg:grid-cols-3">
          {([
            ['defenderUnavailable', 'Defender unavailable'],
            ['firewallUnavailable', 'Firewall unavailable'],
            ['windowsUpdateUnavailable', 'Windows Update unavailable'],
            ['stalePolicyMode', 'Stale policy registry'],
            ['missingPolicyMapping', 'Missing policy mapping'],
            ['failDismExecution', 'Force DISM failure'],
            ['failSfcExecution', 'Force SFC failure'],
            ['recoveryUnavailable', 'Recovery snapshot unavailable'],
            ['simulateInterrupt', 'Simulate mid-repair interruption'],
          ] as Array<[keyof FaultInjectionConfig, string]>).map(([key, label]) => (
            <label key={key} className="flex cursor-pointer items-center gap-2 text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={faults[key]}
                onChange={(e) => onUpdateFaults({ [key]: e.target.checked })}
                className="h-4 w-4 rounded border-slate-300 text-[#0F4C81]"
              />
              <span>{label}</span>
            </label>
          ))}
        </div>
      </section>
    </div>
  );
}
