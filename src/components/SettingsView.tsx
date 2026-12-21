import { RotateCcw } from 'lucide-react';
import type { ScheduleFrequency, SwiSettings, TextScale, UxMode } from '@/src/types/swi';

interface SettingsViewProps {
  settings: SwiSettings;
  onUpdate: (patch: Partial<SwiSettings>) => void;
  onReset: () => void;
}

export function SettingsView({ settings, onUpdate, onReset }: SettingsViewProps) {
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">Settings &amp; Privacy</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Everything runs locally in your browser with zero mandatory accounts, zero telemetry, and no cloud uploads.
        </p>
      </div>

      {/* Mode Selection */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Interface Mode</h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Changing mode alters visibility only. It never grants extra system privileges or bypasses SWI authorization.
        </p>
        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {([
            ['user', 'User Mode (Default)', 'Simple status, 4 actions, plain-language reports.'],
            ['advanced', 'Advanced Mode', 'Full diagnostics, policies, Defender, Firewall, repair tools.'],
            ['audit', 'Technician / Audit', 'Evidence ledger, hash verification, tests, exports.'],
            ['admin', 'Governance Admin', 'Shared intelligence, IP context, multi-domain oversight.'],
          ] as Array<[UxMode, string, string]>).map(([mode, title, desc]) => (
            <button
              key={mode}
              type="button"
              onClick={() => onUpdate({ uxMode: mode })}
              className={`rounded-md border p-3.5 text-left transition-colors ${
                settings.uxMode === mode
                  ? 'border-[#0F4C81] bg-sky-50/50 dark:border-sky-500 dark:bg-sky-950/30'
                  : 'border-slate-200 hover:border-slate-300 dark:border-slate-700'
              }`}
            >
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">{title}</div>
              <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{desc}</div>
            </button>
          ))}
        </div>
      </section>

      {/* Accessibility & Appearance */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Appearance &amp; Accessibility</h2>

        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Color Theme</div>
            <div className="text-slate-500">Choose Light or Dark mode.</div>
          </div>
          <div className="flex items-center gap-1">
            {(['light', 'dark'] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => onUpdate({ theme: t })}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold capitalize ${
                  settings.theme === t
                    ? 'bg-[#0F4C81] text-white'
                    : 'border border-slate-300 text-slate-700 dark:border-slate-700 dark:text-slate-300'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Text Size</div>
            <div className="text-slate-500">Scale interface typography for easier reading.</div>
          </div>
          <select
            value={settings.textScale}
            onChange={(e) => onUpdate({ textScale: e.target.value as TextScale })}
            aria-label="Text size"
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
          >
            <option value="normal">Standard (100%)</option>
            <option value="large">Large (112.5%)</option>
            <option value="xlarge">Extra Large (125%)</option>
          </select>
        </div>

        <label className="flex cursor-pointer items-center justify-between gap-3 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">High Contrast Mode</div>
            <div className="text-slate-500">Increases visual contrast across text and borders.</div>
          </div>
          <input
            type="checkbox"
            checked={settings.highContrast}
            onChange={(e) => onUpdate({ highContrast: e.target.checked })}
            className="h-4 w-4 rounded border-slate-300 text-[#0F4C81]"
          />
        </label>
      </section>

      {/* Optional Scheduling */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Optional Scan Schedule</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Scheduled diagnoses are read-only. No automatic repair, deletion, or silent policy change ever runs.
        </p>
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <span className="font-semibold text-slate-800 dark:text-slate-200">Frequency</span>
          <select
            value={settings.scheduleFrequency}
            onChange={(e) => onUpdate({ scheduleFrequency: e.target.value as ScheduleFrequency })}
            aria-label="Scan schedule frequency"
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
          >
            <option value="manual">Manual only (Default)</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
            <option value="monthly">Monthly</option>
          </select>
        </div>
        <label className="flex cursor-pointer items-center justify-between gap-3 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Respect battery &amp; workload</div>
            <div className="text-slate-500">Defer resource-intensive checks while on low battery or heavy load.</div>
          </div>
          <input
            type="checkbox"
            checked={settings.respectBatteryAndWorkload}
            onChange={(e) => onUpdate({ respectBatteryAndWorkload: e.target.checked })}
            className="h-4 w-4 rounded border-slate-300 text-[#0F4C81]"
          />
        </label>
      </section>

      {/* Governance & Safety Settings */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">SWI Governance &amp; Privacy</h2>

        <label className="flex cursor-pointer items-center justify-between gap-3 text-xs">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Offline Deterministic Mode</div>
            <div className="text-slate-500">Blocks online-only checks and keeps all evaluation local.</div>
          </div>
          <input
            type="checkbox"
            checked={settings.offlineDeterministicOnly}
            onChange={(e) => onUpdate({ offlineDeterministicOnly: e.target.checked })}
            className="h-4 w-4 rounded border-slate-300 text-[#0F4C81]"
          />
        </label>

        <label className="flex cursor-pointer items-center justify-between gap-3 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Require typed AUTHORIZE confirmation</div>
            <div className="text-slate-500">Adds an extra step before issuing single-use repair tokens.</div>
          </div>
          <input
            type="checkbox"
            checked={settings.requireExplicitHumanTyping}
            onChange={(e) => onUpdate({ requireExplicitHumanTyping: e.target.checked })}
            className="h-4 w-4 rounded border-slate-300 text-[#0F4C81]"
          />
        </label>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Authorization Token Lifetime</div>
            <div className="text-slate-500">Single-use approval tokens expire automatically.</div>
          </div>
          <select
            value={settings.tokenExpiryMinutes}
            onChange={(e) => onUpdate({ tokenExpiryMinutes: Number(e.target.value) })}
            aria-label="Authorization token expiry"
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-950"
          >
            <option value={2}>2 minutes</option>
            <option value={5}>5 minutes</option>
            <option value={10}>10 minutes</option>
            <option value={15}>15 minutes</option>
          </select>
        </div>

        <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-400">
          <div className="font-semibold text-slate-800 dark:text-slate-200">Privacy Dashboard</div>
          <ul className="mt-1.5 list-disc space-y-1 pl-4">
            <li>Data stored: local browser <span className="font-mono">localStorage</span> only (findings, ledger, test results, preferences).</li>
            <li>Leaves your device: <strong>Nothing.</strong> No analytics, no telemetry, no cloud account, no API keys.</li>
            <li>Passwords / private keys: Never collected or exported.</li>
          </ul>
        </div>

        <div className="flex items-center justify-between border-t border-slate-200 pt-4 dark:border-slate-800">
          <span className="text-xs text-slate-500">Delete all local prototype state and restore initial baseline snapshot.</span>
          <button
            type="button"
            onClick={onReset}
            className="inline-flex items-center gap-1.5 rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-semibold text-red-700 hover:bg-red-50 whitespace-nowrap dark:border-red-900 dark:bg-slate-900 dark:text-red-400"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            Delete Local Data &amp; Reset
          </button>
        </div>
      </section>
    </div>
  );
}
