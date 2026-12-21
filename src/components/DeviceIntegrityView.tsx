import { StatusLabel } from '@/src/components/StatusLabel';
import { INITIAL_SECURITY_EVENTS } from '@/src/engine/discoveryEngine';
import type { DeviceBaseline } from '@/src/types/swi';

interface DeviceIntegrityViewProps {
  device: DeviceBaseline;
}

export function DeviceIntegrityView({ device }: DeviceIntegrityViewProps) {
  const rows = [
    { label: 'Device ID', value: device.deviceId, state: 'PASS' as const, note: 'Snapshot binding identifier' },
    { label: 'Hostname', value: device.hostname, state: 'PASS' as const, note: 'Simulated lab workstation' },
    { label: 'Operating System', value: `${device.edition} ${device.version} (Build ${device.build})`, state: 'PASS' as const, note: `${device.architecture} architecture` },
    { label: 'Firmware / BIOS Mode', value: device.biosMode, state: 'PASS' as const, note: 'UEFI required for Secure Boot' },
    { label: 'Secure Boot', value: 'Enabled (snapshot)', state: device.secureBoot, note: 'Cannot be changed from user-space SWI actions' },
    { label: 'TPM Version', value: `TPM ${device.tpmVersion}`, state: device.tpmStatus, note: 'Hardware discovery != attestation' },
    { label: 'BitLocker Recovery Escrow', value: 'Verification pending', state: device.bitLockerStatus, note: 'SWI never reads plaintext recovery keys' },
    { label: 'Windows Update Status', value: `${device.pendingSecurityUpdates} pending security update(s)`, state: device.windowsUpdateStatus, note: `Last check: ${new Date(device.lastUpdateCheck).toLocaleString()}` },
    { label: 'DISM Component Store', value: device.dismHealthState, state: device.dismHealthState, note: 'Use Windows Repair to run DISM check' },
    { label: 'SFC System File Checker', value: device.sfcHealthState, state: device.sfcHealthState, note: 'Not assumed healthy until verified' },
    { label: 'Recovery Points Available', value: String(device.recoveryPointsAvailable), state: 'PASS' as const, note: device.lastBackupTimestamp ? `Last backup: ${new Date(device.lastBackupTimestamp).toLocaleString()}` : 'No backup date recorded' },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">Device Integrity &amp; Security Events</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Read-only Windows 11 discovery baseline ({device.evidenceOrigin}). No system modifications made and zero credentials stored.
        </p>
      </div>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Hardware &amp; OS Baseline</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-5 py-2.5 font-medium">Property</th>
                <th className="px-5 py-2.5 font-medium">Observed Value</th>
                <th className="px-5 py-2.5 font-medium">State</th>
                <th className="px-5 py-2.5 font-medium">Boundary / Note</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {rows.map((row) => (
                <tr key={row.label} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td className="px-5 py-2.5 font-semibold text-slate-900 dark:text-slate-100">{row.label}</td>
                  <td className="px-5 py-2.5 font-mono tabular-nums text-slate-700 dark:text-slate-300">{row.value}</td>
                  <td className="px-5 py-2.5">
                    <StatusLabel state={row.state} />
                  </td>
                  <td className="px-5 py-2.5 text-slate-500 dark:text-slate-400">{row.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Read-Only Security Event Records</h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Selected Windows Security, Defender, and Firewall event metadata. Passwords and secrets are never collected.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-5 py-2.5 font-medium">Event ID</th>
                <th className="px-5 py-2.5 font-medium">Timestamp</th>
                <th className="px-5 py-2.5 font-medium">Channel / Provider</th>
                <th className="px-5 py-2.5 font-medium">Observed Summary</th>
                <th className="px-5 py-2.5 font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {INITIAL_SECURITY_EVENTS.map((ev) => (
                <tr key={ev.recordId} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td className="px-5 py-2.5 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                    {ev.eventId}
                  </td>
                  <td className="px-5 py-2.5 font-mono tabular-nums whitespace-nowrap text-slate-600 dark:text-slate-400">
                    {new Date(ev.timestamp).toLocaleString()}
                  </td>
                  <td className="px-5 py-2.5 text-slate-700 dark:text-slate-300">
                    <div className="font-medium">{ev.level}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">{ev.provider}</div>
                  </td>
                  <td className="px-5 py-2.5 text-slate-700 dark:text-slate-300">{ev.summary}</td>
                  <td className="px-5 py-2.5">
                    <StatusLabel state={ev.swiState} />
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
