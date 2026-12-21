import { useMemo, useState } from 'react';
import { ExternalLink } from 'lucide-react';
import { POLICY_REGISTRY } from '@/src/data/policies';
import type { PolicyClassification } from '@/src/types/swi';

export function PolicyRegistryView() {
  const [query, setQuery] = useState('');
  const [classification, setClassification] = useState<'ALL' | PolicyClassification>('ALL');

  const filtered = useMemo(() => {
    return POLICY_REGISTRY.filter((p) => {
      if (classification !== 'ALL' && p.classification !== classification) return false;
      if (query.trim()) {
        const q = query.toLowerCase();
        return (
          p.policyId.toLowerCase().includes(q) ||
          p.title.toLowerCase().includes(q) ||
          p.subsystem.toLowerCase().includes(q) ||
          p.exactRequirement.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [query, classification]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">Microsoft Policy Registry</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Strictly separates public Microsoft Learn documentation from SWI internal governance rules and experimental unmapped checks. No Microsoft policy IDs are invented.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search policies, subsystems..."
          aria-label="Search policy registry"
          className="w-64 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        />
        <select
          value={classification}
          onChange={(e) => setClassification(e.target.value as 'ALL' | PolicyClassification)}
          aria-label="Filter by policy classification"
          className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        >
          <option value="ALL">All Classifications</option>
          <option value="OFFICIAL_MICROSOFT_REQUIREMENT">OFFICIAL_MICROSOFT_REQUIREMENT</option>
          <option value="WINDOWS_SECURITY_CONFIGURATION">WINDOWS_SECURITY_CONFIGURATION</option>
          <option value="SWI_INTERNAL_GOVERNANCE_RULE">SWI_INTERNAL_GOVERNANCE_RULE</option>
          <option value="EXPERIMENTAL_SECURITY_CHECK">EXPERIMENTAL_SECURITY_CHECK</option>
        </select>
      </div>

      <div className="space-y-4">
        {filtered.map((p) => (
          <article
            key={p.policyId}
            className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900"
          >
            <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  <span className="font-semibold text-[#0F4C81] dark:text-sky-400">{p.policyId}</span>
                  <span>·</span>
                  <span>{p.classification}</span>
                  <span>·</span>
                  <span className={p.status === 'UNMAPPED' ? 'font-semibold text-amber-700 dark:text-amber-400' : ''}>
                    {p.status}
                  </span>
                </div>
                <h2 className="mt-1 text-sm font-bold text-slate-900 dark:text-slate-100">{p.title}</h2>
              </div>

              {p.officialSourceUrl ? (
                <a
                  href={p.officialSourceUrl}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="inline-flex items-center gap-1 font-semibold text-[#0F4C81] hover:underline whitespace-nowrap shrink-0 dark:text-sky-400"
                >
                  Official Source
                  <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                </a>
              ) : (
                <span className="font-medium text-slate-500">Internal / Unmapped</span>
              )}
            </div>

            <p className="mt-3 text-slate-700 dark:text-slate-300">{p.exactRequirement}</p>

            <dl className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <dt className="font-medium text-slate-500">Publisher</dt>
                <dd className="mt-0.5 text-slate-800 dark:text-slate-200">{p.publisher}</dd>
              </div>
              <div>
                <dt className="font-medium text-slate-500">Applicable Windows</dt>
                <dd className="mt-0.5 text-slate-800 dark:text-slate-200">{p.windowsEditionVersion}</dd>
              </div>
              <div>
                <dt className="font-medium text-slate-500">Subsystem</dt>
                <dd className="mt-0.5 text-slate-800 dark:text-slate-200">{p.subsystem}</dd>
              </div>
              <div>
                <dt className="font-medium text-slate-500">Version / Retrieval Date</dt>
                <dd className="mt-0.5 font-mono tabular-nums text-slate-800 dark:text-slate-200">
                  {p.publicationDateVersion} · Retrieved {p.retrievalDate}
                </dd>
              </div>
              <div>
                <dt className="font-medium text-slate-500">Required Evidence</dt>
                <dd className="mt-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  {p.requiredEvidence.join(', ')}
                </dd>
              </div>
              <div>
                <dt className="font-medium text-slate-500">Related Repair Ops</dt>
                <dd className="mt-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  {p.relatedRepairOps.length > 0 ? p.relatedRepairOps.join(', ') : 'None (review/read-only only)'}
                </dd>
              </div>
              <div className="sm:col-span-2 lg:col-span-3">
                <dt className="font-medium text-slate-500">Verification Method &amp; Known Limitations</dt>
                <dd className="mt-0.5 text-slate-700 dark:text-slate-300">
                  {p.verificationMethod} — <span className="text-slate-500 dark:text-slate-400">{p.knownLimitations}</span>
                </dd>
              </div>
            </dl>
          </article>
        ))}
      </div>
    </div>
  );
}
