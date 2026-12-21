import { StatusLabel } from '@/src/components/StatusLabel';
import type { DefenderStatus, FirewallProfileStatus, FirewallRule } from '@/src/types/swi';

interface DefenderFirewallViewProps {
  defender: DefenderStatus;
  firewallProfiles: FirewallProfileStatus[];
  firewallRules: FirewallRule[];
  defenderUnavailable: boolean;
  firewallUnavailable: boolean;
  onRunDefenderCheck: () => void;
  onRunDefenderScan: () => void;
  onRunFirewallInspect: () => void;
  onDisableRuleProposal: (ruleId: string) => void;
}

export function DefenderFirewallView({
  defender,
  firewallProfiles,
  firewallRules,
  defenderUnavailable,
  firewallUnavailable,
  onRunDefenderCheck,
  onRunDefenderScan,
  onRunFirewallInspect,
  onDisableRuleProposal,
}: DefenderFirewallViewProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">Microsoft Defender &amp; Firewall</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Integrates with native Windows protections without replacing, disabling, or bypassing Microsoft Defender or Firewall.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onRunDefenderCheck}
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            Check Defender
          </button>
          <button
            type="button"
            onClick={onRunDefenderScan}
            className="rounded-md bg-[#0F4C81] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
          >
            Propose Quick Scan
          </button>
          <button
            type="button"
            onClick={onRunFirewallInspect}
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            Inspect Firewall
          </button>
        </div>
      </div>

      <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Microsoft Defender Antivirus Status</h2>
          <StatusLabel state={defenderUnavailable ? 'UNKNOWN' : defender.swiState} />
        </div>

        {defenderUnavailable ? (
          <p className="mt-4 text-xs text-slate-600 dark:text-slate-400">
            Defender service is currently simulated as unavailable. SWI reports <span className="font-mono font-semibold">UNKNOWN</span> and never falsely assumes protection is healthy.
          </p>
        ) : (
          <dl className="mt-4 grid gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <dt className="text-slate-500">Real-Time Protection</dt>
              <dd className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                {defender.realTimeProtection ? 'ENABLED' : 'DISABLED'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Tamper Protection</dt>
              <dd className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                {defender.tamperProtection ? 'ENABLED' : 'DISABLED'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Signature Version</dt>
              <dd className="mt-1 font-mono tabular-nums text-slate-900 dark:text-slate-100">{defender.signatureVersion}</dd>
            </div>
            <div>
              <dt className="text-slate-500">Active Threats / Exclusions</dt>
              <dd className="mt-1 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {defender.activeThreats} threats · {defender.exclusionsCount} exclusion
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Last Quick Scan</dt>
              <dd className="mt-1 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                {new Date(defender.lastQuickScan).toLocaleString()}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Last Full Scan</dt>
              <dd className="mt-1 font-mono text-slate-500">{defender.lastFullScan ?? 'NOT_ASSESSED'}</dd>
            </div>
          </dl>
        )}
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Firewall Profiles</h2>
          {firewallUnavailable && <StatusLabel state="UNKNOWN" />}
        </div>
        <div className="grid divide-y divide-slate-200 sm:grid-cols-3 sm:divide-x sm:divide-y-0 dark:divide-slate-800">
          {firewallProfiles.map((p) => (
            <div key={p.name} className="p-5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-sm font-bold text-slate-900 dark:text-slate-100">{p.name}</span>
                <StatusLabel state={firewallUnavailable ? 'UNKNOWN' : p.swiState} />
              </div>
              <div className="mt-3 space-y-1 text-slate-600 dark:text-slate-400">
                <div>Enabled: <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{p.enabled ? 'TRUE' : 'FALSE'}</span></div>
                <div>Inbound Default: <span className="font-mono">{p.inboundDefault}</span></div>
                <div>Logging Dropped Packets: <span className="font-mono">{p.loggingEnabled ? 'ON' : 'OFF'}</span></div>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Firewall Rules Inspection</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-5 py-2.5 font-medium">Rule ID / Name</th>
                <th className="px-5 py-2.5 font-medium">Scope</th>
                <th className="px-5 py-2.5 font-medium">Origin</th>
                <th className="px-5 py-2.5 font-medium">Enabled</th>
                <th className="px-5 py-2.5 font-medium">State</th>
                <th className="px-5 py-2.5 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {firewallRules.map((rule) => (
                <tr key={rule.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td className="px-5 py-3">
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">{rule.id}</div>
                    <div className="text-slate-600 dark:text-slate-400">{rule.name}</div>
                    <div className="mt-0.5 font-mono text-[10px] text-slate-400">{rule.programPath}</div>
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                    <div>{rule.direction} {rule.action} · {rule.protocol} {rule.localPort}</div>
                    <div className="text-slate-500">Remote: {rule.remoteAddress} · {rule.profile}</div>
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                    {rule.publisherStatus}
                  </td>
                  <td className="px-5 py-3 font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {rule.enabled ? 'TRUE' : 'FALSE'}
                  </td>
                  <td className="px-5 py-3">
                    <StatusLabel state={rule.swiState} />
                  </td>
                  <td className="px-5 py-3 text-right">
                    {rule.enabled && rule.publisherStatus === 'UNKNOWN_ORIGIN' ? (
                      <button
                        type="button"
                        onClick={() => onDisableRuleProposal(rule.id)}
                        className="rounded-md bg-[#0F4C81] px-3 py-1.5 font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
                      >
                        Propose Disable
                      </button>
                    ) : (
                      <span className="text-slate-400">—</span>
                    )}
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
