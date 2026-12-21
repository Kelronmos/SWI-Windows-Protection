import { StatusLabel } from '@/src/components/StatusLabel';
import type { AdminAccount, InstalledApp } from '@/src/types/swi';

interface AppIntegrityViewProps {
  apps: InstalledApp[];
  adminAccounts: AdminAccount[];
  onVerifySignatures: () => void;
  onAuditPrivileges: () => void;
}

export function AppIntegrityView({ apps, adminAccounts, onVerifySignatures, onAuditPrivileges }: AppIntegrityViewProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">Application Integrity &amp; Privileges</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Verifies Authenticode signatures, SHA-256 hashes, and local administrator membership without automatically removing software or demoting accounts.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onVerifySignatures}
            className="rounded-md bg-[#0F4C81] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap shrink-0"
          >
            Re-Verify Signatures
          </button>
          <button
            type="button"
            onClick={onAuditPrivileges}
            className="rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            Audit Privileges
          </button>
        </div>
      </div>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Installed Application Inventory</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-5 py-2.5 font-medium">Application / Publisher</th>
                <th className="px-5 py-2.5 font-medium">Version</th>
                <th className="px-5 py-2.5 font-medium">Signature &amp; Privilege</th>
                <th className="px-5 py-2.5 font-medium">SHA-256 Digest</th>
                <th className="px-5 py-2.5 font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {apps.map((app) => (
                <tr key={app.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td className="px-5 py-3">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{app.name}</div>
                    <div className="mt-0.5 text-slate-500 dark:text-slate-400">{app.publisher}</div>
                    <div className="mt-0.5 font-mono text-[10px] text-slate-400">{app.installPath}</div>
                  </td>
                  <td className="px-5 py-3 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    <div>{app.version}</div>
                    <div className="text-[11px] text-slate-500">{app.updateState}</div>
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                    <div>{app.signatureStatus}</div>
                    <div className="text-slate-500">{app.privilegeScope}</div>
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {app.sha256.slice(0, 16)}…
                  </td>
                  <td className="px-5 py-3">
                    <StatusLabel state={app.swiState} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Local Accounts &amp; Admin Privileges</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-5 py-2.5 font-medium">Account</th>
                <th className="px-5 py-2.5 font-medium">Type</th>
                <th className="px-5 py-2.5 font-medium">MFA / Hello</th>
                <th className="px-5 py-2.5 font-medium">Review Note</th>
                <th className="px-5 py-2.5 font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {adminAccounts.map((acc) => (
                <tr key={acc.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td className="px-5 py-3 font-mono font-semibold text-slate-900 dark:text-slate-100">{acc.username}</td>
                  <td className="px-5 py-3 font-mono text-slate-700 dark:text-slate-300">{acc.accountType}</td>
                  <td className="px-5 py-3">
                    <StatusLabel state={acc.mfaOrHelloConfigured} />
                  </td>
                  <td className="px-5 py-3 text-slate-600 dark:text-slate-400">{acc.reviewNote}</td>
                  <td className="px-5 py-3">
                    <StatusLabel state={acc.swiState} />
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
