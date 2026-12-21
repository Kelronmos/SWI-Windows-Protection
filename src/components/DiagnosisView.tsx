import { useState } from 'react';
import { ChevronDown, ChevronRight, Download, Play } from 'lucide-react';
import { DIAGNOSTIC_MODULES, DIAGNOSTIC_PROFILES } from '@/src/data/diagnostics';
import { StatusLabel } from '@/src/components/StatusLabel';
import { triggerBlobDownload } from '@/src/engine/crypto';
import { generateReadOnlyCollectorScript } from '@/src/engine/discoveryEngine';
import type { DiagnosticProfileId, DiagnosticScanRun, UxMode } from '@/src/types/swi';

interface DiagnosisViewProps {
  uxMode: UxMode;
  activeProfileId: DiagnosticProfileId;
  selectedModuleIds: string[];
  scanHistory: DiagnosticScanRun[];
  isScanning: boolean;
  scanProgress: number;
  scanStatusText: string;
  onSelectProfile: (profileId: DiagnosticProfileId) => void;
  onToggleCustomModule: (moduleId: string) => void;
  onRunScan: (profileId?: DiagnosticProfileId) => void;
}

export function DiagnosisView({
  uxMode,
  activeProfileId,
  selectedModuleIds,
  scanHistory,
  isScanning,
  scanProgress,
  scanStatusText,
  onSelectProfile,
  onToggleCustomModule,
  onRunScan,
}: DiagnosisViewProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const isUser = uxMode === 'user';

  const handleDownloadCollector = () => {
    const script = generateReadOnlyCollectorScript();
    triggerBlobDownload(new Blob([script], { type: 'text/plain;charset=utf-8' }), 'swi-discovery-readonly.ps1');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            {isUser ? 'PC Diagnosis' : 'Diagnostic Configuration Centre'}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            {isUser
              ? 'Preview profile planner (sandbox only). For real PC, laptop, or phone checks, use Device Agent (Live).'
              : 'Configure profiles and inspect all 12 modular diagnostic engines (A–L). Live hardware checks run only through the paired Device Agent.'}
          </p>
        </div>

        <div className="flex items-center gap-2">
          {!isUser && (
            <button
              type="button"
              onClick={handleDownloadCollector}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Read-Only PS1 Collector
            </button>
          )}
          <button
            type="button"
            onClick={() => onRunScan(activeProfileId)}
            disabled={isScanning}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            {isScanning ? 'Running Scan...' : 'Start Diagnosis'}
          </button>
        </div>
      </div>

      {isScanning && (
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900" aria-live="polite">
          <div className="flex items-center justify-between text-xs font-semibold text-slate-800 dark:text-slate-200">
            <span>{scanStatusText}</span>
            <span className="font-mono tabular-nums">{scanProgress}%</span>
          </div>
          <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
            <div
              className="h-full bg-[#0F4C81] transition-all duration-200 dark:bg-sky-500"
              style={{ width: `${scanProgress}%` }}
            />
          </div>
        </div>
      )}

      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {DIAGNOSTIC_PROFILES.filter((p) => (isUser ? p.id !== 'custom' : true)).map((profile) => {
          const selected = activeProfileId === profile.id;
          return (
            <button
              key={profile.id}
              type="button"
              onClick={() => onSelectProfile(profile.id)}
              className={`rounded-lg border p-4 text-left transition-colors ${
                selected
                  ? 'border-[#0F4C81] bg-sky-50/50 dark:border-sky-500 dark:bg-sky-950/30'
                  : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">{profile.label}</span>
                <span className="font-mono text-[11px] text-slate-500 tabular-nums dark:text-slate-400">
                  {profile.estimatedTime}
                </span>
              </div>
              <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">{profile.description}</p>
              <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
                {profile.moduleIds.length} module(s) included
              </p>
            </button>
          );
        })}
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            {isUser ? 'What this diagnosis checks' : 'Diagnostic Modules (A–L)'}
          </h2>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {DIAGNOSTIC_MODULES.map((mod) => {
            const isExpanded = expandedId === mod.id;
            const isSelected = selectedModuleIds.includes(mod.id);
            return (
              <div key={mod.id} className="px-5 py-3.5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-3">
                    {!isUser && activeProfileId === 'custom' && (
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={() => onToggleCustomModule(mod.id)}
                        aria-label={`Include module ${mod.name}`}
                        className="h-4 w-4 rounded border-slate-300 text-[#0F4C81]"
                      />
                    )}
                    <button
                      type="button"
                      onClick={() => setExpandedId(isExpanded ? null : mod.id)}
                      className="flex items-center gap-2 text-left"
                      aria-expanded={isExpanded}
                    >
                      {isExpanded ? (
                        <ChevronDown className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                      ) : (
                        <ChevronRight className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                      )}
                      <div>
                        <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {isUser ? mod.name : `${mod.code} · ${mod.name}`}
                        </div>
                        <div className="text-xs text-slate-600 dark:text-slate-400">{mod.shortDescription}</div>
                      </div>
                    </button>
                  </div>

                  <StatusLabel state={mod.defaultStatus} plainLanguage={isUser} />
                </div>

                {isExpanded && (
                  <div className="mt-3 ml-6 space-y-3 border-t border-slate-200 pt-3 text-xs dark:border-slate-800">
                    <div>
                      <span className="font-semibold text-slate-700 dark:text-slate-300">Why does this matter? </span>
                      <span className="text-slate-600 dark:text-slate-400">{mod.whyItMatters}</span>
                    </div>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <div className="font-semibold text-slate-700 dark:text-slate-300">Observed</div>
                        <p className="mt-0.5 text-slate-600 dark:text-slate-400">{mod.observedSummary}</p>
                      </div>
                      <div>
                        <div className="font-semibold text-slate-700 dark:text-slate-300">Unknown / Limitations</div>
                        <p className="mt-0.5 text-slate-600 dark:text-slate-400">{mod.unknownSummary}</p>
                      </div>
                    </div>
                    {!isUser && (
                      <div className="grid gap-3 rounded-md border border-slate-200 bg-slate-50 p-3 sm:grid-cols-3 dark:border-slate-800 dark:bg-slate-950">
                        <div>
                          <div className="text-[11px] font-medium text-slate-500">Module ID / Permission</div>
                          <div className="mt-0.5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
                            {mod.id} · {mod.requiredPermissions}
                          </div>
                        </div>
                        <div>
                          <div className="text-[11px] font-medium text-slate-500">Data Collected</div>
                          <div className="mt-0.5 text-[11px] text-slate-700 dark:text-slate-300">
                            {mod.dataCollected.join(', ')}
                          </div>
                        </div>
                        <div>
                          <div className="text-[11px] font-medium text-slate-500">Data NOT Collected</div>
                          <div className="mt-0.5 text-[11px] text-slate-700 dark:text-slate-300">
                            {mod.dataNotCollected.join(', ')}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {scanHistory.length > 0 && (
        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Recent Diagnoses</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-2.5 font-medium">Run Time</th>
                  <th className="px-5 py-2.5 font-medium">Profile</th>
                  <th className="px-5 py-2.5 font-medium text-right">Checked</th>
                  <th className="px-5 py-2.5 font-medium text-right">Not Observable</th>
                  <th className="px-5 py-2.5 font-medium text-right">Open Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {scanHistory.map((run) => (
                  <tr key={run.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                    <td className="px-5 py-2.5 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {new Date(run.completedAt).toLocaleString()}
                    </td>
                    <td className="px-5 py-2.5 font-medium text-slate-900 dark:text-slate-100">{run.profileLabel}</td>
                    <td className="px-5 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {run.modulesChecked}
                    </td>
                    <td className="px-5 py-2.5 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {run.modulesUnsupported}
                    </td>
                    <td className="px-5 py-2.5 text-right font-mono tabular-nums text-amber-700 dark:text-amber-400">
                      {run.issuesFound}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
