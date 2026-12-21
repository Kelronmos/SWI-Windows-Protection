import { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { DOMAIN_PROFILES, INITIAL_SHARE_GRANTS } from '@/src/data/multiDomainData';
import { StatusLabel } from '@/src/components/StatusLabel';
import { checkCrossDomainAccess, DOMAIN_ONBOARDING_STEPS } from '@/src/engine/multiDomainEngine';
import type { CrossDomainShareGrant, SwiDomainId } from '@/src/types/swi';

export function DomainsView() {
  const [activeDomain, setActiveDomain] = useState<SwiDomainId>('EDUCATION');
  const [grants, setGrants] = useState<CrossDomainShareGrant[]>(INITIAL_SHARE_GRANTS);
  const [sourceTest, setSourceTest] = useState<SwiDomainId>('EDUCATION');
  const [targetTest, setTargetTest] = useState<SwiDomainId>('PUBLIC');
  const [accessCheckResult, setAccessCheckResult] = useState<{ allowed: boolean; reason: string; state: 'PASS' | 'PERMIT' | 'REFUSE' } | null>(null);

  const selected = DOMAIN_PROFILES.find((d) => d.id === activeDomain) ?? DOMAIN_PROFILES[0];

  const toggleRevokeGrant = (id: string) => {
    setGrants((prev) => prev.map((g) => (g.id === id ? { ...g, revoked: !g.revoked } : g)));
  };

  const runIsolationCheck = () => {
    const decision = checkCrossDomainAccess({
      sourceDomain: sourceTest,
      requestingDomain: targetTest,
      grants,
    });
    setAccessCheckResult({
      allowed: decision.allowed,
      reason: decision.reason,
      state: decision.allowed ? (decision.state === 'PERMIT' ? 'PERMIT' : 'PASS') : 'REFUSE',
    });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
          Multi-Domain Workspaces (Education · Public · Security)
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          One shared SWI governance foundation across three strictly isolated operational domains. No domain can read or modify another domain&apos;s private records without explicit, revocable sharing authorization.
        </p>
      </div>

      {/* Domain selector cards */}
      <div className="grid gap-4 md:grid-cols-3">
        {DOMAIN_PROFILES.map((d) => {
          const isSelected = d.id === activeDomain;
          return (
            <button
              key={d.id}
              type="button"
              onClick={() => setActiveDomain(d.id)}
              className={`rounded-lg border p-5 text-left transition-colors ${
                isSelected
                  ? 'border-[#0F4C81] bg-sky-50/50 dark:border-sky-500 dark:bg-sky-950/30'
                  : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-bold text-[#0F4C81] dark:text-sky-400">{d.id}</span>
                <Lock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              </div>
              <h2 className="mt-2 text-sm font-bold text-slate-900 dark:text-slate-100">{d.name}</h2>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{d.purpose}</p>
              <div className="mt-3 font-mono text-[10px] text-slate-500">
                {d.registryName} · Retention: {d.retentionDays}d
              </div>
            </button>
          );
        })}
      </div>

      {/* Selected domain detail */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div>
            <div className="font-mono text-[11px] text-slate-500">
              {selected.evidenceNamespace} · Classification: {selected.dataClassification}
            </div>
            <h2 className="mt-1 text-base font-bold text-slate-900 dark:text-slate-100">{selected.name}</h2>
          </div>
          <span className="font-mono font-semibold text-slate-600 dark:text-slate-300">
            Default cross-domain sharing: OFF
          </span>
        </div>

        <div className="mt-4 grid gap-6 md:grid-cols-2">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Domain Safeguards</div>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-slate-600 dark:text-slate-400">
              {selected.safeguards.map((s) => <li key={s}>{s}</li>)}
            </ul>
          </div>
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Domain Roles</div>
            <div className="mt-1.5 flex flex-wrap gap-1.5 text-[11px] text-slate-700 dark:text-slate-300">
              {selected.roles.map((r, i) => (
                <span key={r}>
                  {r}{i < selected.roles.length - 1 ? ' ·' : ''}
                </span>
              ))}
            </div>
          </div>
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Isolated Policy Registry ({selected.registryName})</div>
            <div className="mt-1.5 space-y-2">
              {selected.keyPolicies.map((p) => (
                <div key={p.policyId} className="rounded-md border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950">
                  <div className="font-mono text-[11px] font-semibold text-[#0F4C81] dark:text-sky-400">
                    {p.policyId} · {p.sourceType}
                  </div>
                  <div className="mt-0.5 font-semibold text-slate-900 dark:text-slate-100">{p.title}</div>
                  <p className="mt-0.5 text-slate-600 dark:text-slate-400">{p.summary}</p>
                </div>
              ))}
            </div>
          </div>
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Domain-Scoped Reports</div>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-slate-600 dark:text-slate-400">
              {selected.reports.map((rep) => <li key={rep}>{rep}</li>)}
            </ul>
          </div>
        </div>
      </section>

      {/* Cross-domain sharing controls & live isolation tester */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Active Cross-Domain Share Grants</h2>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {grants.map((g) => (
              <div key={g.id} className="flex flex-wrap items-start justify-between gap-3 px-5 py-3.5 text-xs">
                <div>
                  <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {g.originatingDomain} → {g.receivingDomain} ({g.scope})
                  </div>
                  <p className="mt-0.5 text-slate-600 dark:text-slate-400">{g.purpose}</p>
                  <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                    Expires {g.expiresAt.slice(0, 10)} · {g.revoked ? 'REVOKED' : 'ACTIVE'}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => toggleRevokeGrant(g.id)}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold whitespace-nowrap ${
                    g.revoked
                      ? 'bg-[#0F4C81] text-white'
                      : 'border border-red-300 text-red-700 hover:bg-red-50 dark:border-red-900 dark:text-red-400'
                  }`}
                >
                  {g.revoked ? 'Restore Grant' : 'Revoke Grant'}
                </button>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Live Isolation Check</h2>
          </div>
          <p className="mt-1 text-slate-500">
            Verify that unauthorized cross-domain reads (e.g., Education → Public) are strictly REFUSED.
          </p>
          <div className="mt-4 flex flex-wrap items-center gap-2">
            <select
              value={sourceTest}
              onChange={(e) => setSourceTest(e.target.value as SwiDomainId)}
              aria-label="Originating domain"
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
            >
              <option value="EDUCATION">From: EDUCATION</option>
              <option value="PUBLIC">From: PUBLIC</option>
              <option value="SECURITY">From: SECURITY</option>
            </select>
            <span className="text-slate-400">→</span>
            <select
              value={targetTest}
              onChange={(e) => setTargetTest(e.target.value as SwiDomainId)}
              aria-label="Requesting domain"
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
            >
              <option value="PUBLIC">To: PUBLIC</option>
              <option value="EDUCATION">To: EDUCATION</option>
              <option value="SECURITY">To: SECURITY</option>
            </select>
            <button
              type="button"
              onClick={runIsolationCheck}
              className="rounded-md bg-[#0F4C81] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[#0c3d68]"
            >
              Check Access
            </button>
          </div>
          {accessCheckResult && (
            <div className="mt-4 flex items-center justify-between gap-3 rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              <span className="text-slate-700 dark:text-slate-300">{accessCheckResult.reason}</span>
              <StatusLabel state={accessCheckResult.state} />
            </div>
          )}
        </section>
      </div>

      {/* Guided 10-step onboarding checklist */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Guided Domain Onboarding Sequence (10 Steps)</h2>
        <ol className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
          {DOMAIN_ONBOARDING_STEPS.map((step, i) => (
            <li key={step} className="rounded-md border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-mono text-[10px] font-semibold text-[#0F4C81] dark:text-sky-400">
                STEP {String(i + 1).padStart(2, '0')}
              </div>
              <div className="mt-1 text-slate-700 dark:text-slate-300">{step}</div>
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
