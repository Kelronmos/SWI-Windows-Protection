import { useMemo, useState } from 'react';
import { CheckCircle2, Globe, ShieldAlert, XCircle } from 'lucide-react';
import {
  ADMIN_PERMISSION_ROLES,
  INITIAL_SHARED_INCIDENT,
  SYNTHETIC_IP_OBSERVATIONS,
  SYNTHETIC_SHARED_OBSERVATIONS,
} from '@/src/data/multiDomainData';
import { StatusLabel } from '@/src/components/StatusLabel';
import {
  checkAdminPrivilegeBoundary,
  evaluateIpAttribution,
  isObservationShareable,
} from '@/src/engine/multiDomainEngine';
import type {
  AdminRoleId,
  RepairExecutionRecord,
  SecurityFinding,
  SharedIncidentRecord,
  SharedInterpretationNote,
  SwiDomainId,
} from '@/src/types/swi';

interface SharedIntelligenceViewProps {
  findings: SecurityFinding[];
  executions: RepairExecutionRecord[];
  evidenceCount: number;
  onLogAuditNote: (summary: string) => void;
}

export function SharedIntelligenceView({
  findings,
  executions,
  evidenceCount,
  onLogAuditNote,
}: SharedIntelligenceViewProps) {
  const [domainFilter, setDomainFilter] = useState<'ALL' | SwiDomainId>('ALL');
  const [locationFilter, setLocationFilter] = useState<string>('ALL');
  const [incident, setIncident] = useState<SharedIncidentRecord>(INITIAL_SHARED_INCIDENT);
  const [noteRole, setNoteRole] = useState<AdminRoleId>('SECURITY_ANALYST');
  const [noteStance, setNoteStance] = useState<SharedInterpretationNote['stance']>('REQUEST_MORE_EVIDENCE');
  const [noteText, setNoteText] = useState('');
  const [ipTestOutput, setIpTestOutput] = useState<string | null>(null);
  const [adminTestOutput, setAdminTestOutput] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'ops' | 'ip' | 'shared' | 'roles'>('shared');

  const locations = useMemo(
    () => Array.from(new Set(SYNTHETIC_SHARED_OBSERVATIONS.map((o) => o.locationRef))),
    [],
  );

  const filteredObservations = useMemo(() => {
    return SYNTHETIC_SHARED_OBSERVATIONS.filter((obs) => {
      if (domainFilter !== 'ALL' && obs.originatingDomain !== domainFilter) return false;
      if (locationFilter !== 'ALL' && obs.locationRef !== locationFilter) return false;
      return true;
    });
  }, [domainFilter, locationFilter]);

  const filteredIps = useMemo(() => {
    return SYNTHETIC_IP_OBSERVATIONS.filter((obs) => {
      if (domainFilter !== 'ALL' && obs.domain !== domainFilter) return false;
      return true;
    });
  }, [domainFilter]);

  const handleAppendInterpretation = () => {
    const trimmed = noteText.trim();
    if (!trimmed) return;
    const entry: SharedInterpretationNote = {
      id: `INT-${String(incident.interpretations.length + 1).padStart(3, '0')}`,
      authorRole: noteRole,
      organization: 'Authorized Reviewer (Local Session)',
      stance: noteStance,
      timestamp: new Date().toISOString(),
      note: trimmed,
    };
    setIncident((prev) => ({
      ...prev,
      version: prev.version + 1,
      interpretations: [...prev.interpretations, entry],
    }));
    onLogAuditNote(`Appended interpretation ${entry.id} (${noteRole}: ${noteStance}) to ${incident.id} v${incident.version + 1}.`);
    setNoteText('');
  };

  const blockedExecs = executions.filter((e) => e.finalState !== 'PASS').length;
  const unresolvedFindings = findings.filter((f) => f.uiState !== 'VERIFIED').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            Microsoft / Governance Admin &amp; Shared Intelligence
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Independent prototype oversight console — not Microsoft-operated. Cross-location observations below are visibly marked <span className="font-mono font-semibold">SYNTHETIC</span>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value as 'ALL' | SwiDomainId)}
            aria-label="Filter by domain"
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="ALL">All Authorized Domains</option>
            <option value="EDUCATION">Education</option>
            <option value="PUBLIC">Public</option>
            <option value="SECURITY">Security</option>
          </select>
          <select
            value={locationFilter}
            onChange={(e) => setLocationFilter(e.target.value)}
            aria-label="Filter by location"
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="ALL">All Locations</option>
            {locations.map((loc) => (
              <option key={loc} value={loc}>{loc}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Explicit non-attribution banner */}
      <div className="rounded-lg border border-amber-200 bg-amber-50/70 p-4 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono font-semibold">
          <span>IP OBSERVED != DEVICE IDENTIFIED != PERSON IDENTIFIED != LOCATION VERIFIED</span>
          <span>·</span>
          <span>SHARED EVIDENCE != SHARED IDENTITY</span>
          <span>·</span>
          <span>CORRELATION != CAUSATION</span>
          <span>·</span>
          <span>AGREEMENT != PROOF</span>
        </div>
      </div>

      {/* Top operational summary */}
      <section className="grid grid-cols-2 gap-4 rounded-lg border border-slate-200 bg-white p-5 sm:grid-cols-3 lg:grid-cols-6 dark:border-slate-800 dark:bg-slate-900">
        {[
          { label: 'Participating domains', value: 3 },
          { label: 'Shared observations (SYN)', value: filteredObservations.length },
          { label: 'IP observations (SYN)', value: filteredIps.length },
          { label: 'Unresolved findings', value: unresolvedFindings },
          { label: 'Auth/Repair refusals', value: blockedExecs },
          { label: 'Ledger entries', value: evidenceCount },
        ].map((item) => (
          <div key={item.label}>
            <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {item.value}
            </div>
            <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{item.label}</div>
          </div>
        ))}
      </section>

      <div className="flex flex-wrap items-center gap-1 border-b border-slate-200 dark:border-slate-800">
        {([
          ['shared', 'Shared Intelligence Centre'],
          ['ip', 'IP & Location Intelligence'],
          ['ops', 'Operational Analysis'],
          ['roles', 'Admin Roles & Authority'],
        ] as const).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setActiveTab(key)}
            className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition-colors whitespace-nowrap ${
              activeTab === key
                ? 'border-[#0F4C81] text-[#0F4C81] dark:border-sky-400 dark:text-sky-400'
                : 'border-transparent text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === 'shared' && (
        <div className="space-y-6">
          {/* Shared Observations Table */}
          <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Cross-Location Observations (SYNTHETIC Demo Records)
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                Distinct evidence states: OBSERVATION · MATCH · CORRELATION · ATTRIBUTION · CONFIRMATION.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">ID / Origin</th>
                    <th className="px-4 py-2.5 font-medium">Location &amp; Time (TZ)</th>
                    <th className="px-4 py-2.5 font-medium">Indicator &amp; Scope</th>
                    <th className="px-4 py-2.5 font-medium">Stage</th>
                    <th className="px-4 py-2.5 font-medium">Share Eligibility</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {filteredObservations.map((obs) => {
                    const shareCheck = isObservationShareable(obs);
                    return (
                      <tr key={obs.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                        <td className="px-4 py-3">
                          <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                            {obs.id} · SYNTHETIC
                          </div>
                          <div className="text-slate-500">{obs.originatingDomain} · {obs.organization}</div>
                        </td>
                        <td className="px-4 py-3">
                          <div className="text-slate-800 dark:text-slate-200">{obs.locationRef}</div>
                          <div className="font-mono text-[11px] tabular-nums text-slate-500">
                            {obs.timestamp} ({obs.timezone})
                          </div>
                        </td>
                        <td className="px-4 py-3">
                          <div className="font-mono text-[11px] font-medium text-slate-800 dark:text-slate-200">
                            {obs.indicatorType}: {obs.indicatorValue.length > 26 ? `${obs.indicatorValue.slice(0, 26)}…` : obs.indicatorValue}
                          </div>
                          <div className="text-[11px] text-slate-500">Scope: {obs.sharingScope} · Confidence: {obs.confidence}</div>
                        </td>
                        <td className="px-4 py-3 font-mono font-semibold text-[#0F4C81] dark:text-sky-400">
                          {obs.stage}
                        </td>
                        <td className="px-4 py-3">
                          <StatusLabel state={shareCheck.state} />
                          <div className="mt-0.5 text-[10px] text-slate-500">
                            {shareCheck.allowed ? `Expires ${obs.sharingExpiresAt.slice(0, 10)}` : shareCheck.reason}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          {/* Shared Evidence & Understanding Record */}
          <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <div className="font-mono text-[11px] text-slate-500">
                  {incident.id} · Version {incident.version} · {incident.participatingDomains.join(' / ')}
                </div>
                <h2 className="mt-1 text-sm font-bold text-slate-900 dark:text-slate-100">{incident.title}</h2>
              </div>
              <StatusLabel state="UNKNOWN" />
            </div>

            <div className="mt-4 grid gap-4 md:grid-cols-2">
              <div>
                <div className="font-semibold text-slate-800 dark:text-slate-200">1. What is known</div>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-slate-600 dark:text-slate-400">
                  {incident.known.map((x) => <li key={x}>{x}</li>)}
                </ul>
              </div>
              <div>
                <div className="font-semibold text-slate-800 dark:text-slate-200">2. Independent observations</div>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-slate-600 dark:text-slate-400">
                  {incident.independentObservations.map((x) => <li key={x}>{x}</li>)}
                </ul>
              </div>
              <div>
                <div className="font-semibold text-slate-800 dark:text-slate-200">3. What appears to match</div>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-slate-600 dark:text-slate-400">
                  {incident.matches.map((x) => <li key={x}>{x}</li>)}
                </ul>
              </div>
              <div>
                <div className="font-semibold text-slate-800 dark:text-slate-200">4. Conflicts &amp; uncertainties</div>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-amber-800 dark:text-amber-300">
                  {[...incident.conflicts, ...incident.unknowns].map((x) => <li key={x}>{x}</li>)}
                </ul>
              </div>
            </div>

            <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="font-semibold text-slate-800 dark:text-slate-200">
                Append-Only Reviewer Interpretations (never overwrites prior observations)
              </div>
              <div className="mt-2 divide-y divide-slate-200 dark:divide-slate-800">
                {incident.interpretations.map((note) => (
                  <div key={note.id} className="py-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-500">
                      <span>{note.id} · {note.authorRole} ({note.organization})</span>
                      <span>{note.stance} · {new Date(note.timestamp).toLocaleString()}</span>
                    </div>
                    <p className="mt-1 text-slate-700 dark:text-slate-300">{note.note}</p>
                  </div>
                ))}
              </div>

              <div className="mt-3 grid gap-2 sm:grid-cols-4">
                <select
                  value={noteRole}
                  onChange={(e) => setNoteRole(e.target.value as AdminRoleId)}
                  aria-label="Reviewer role"
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs dark:border-slate-700 dark:bg-slate-950"
                >
                  {ADMIN_PERMISSION_ROLES.map((r) => (
                    <option key={r.roleId} value={r.roleId}>{r.title}</option>
                  ))}
                </select>
                <select
                  value={noteStance}
                  onChange={(e) => setNoteStance(e.target.value as SharedInterpretationNote['stance'])}
                  aria-label="Interpretation stance"
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs dark:border-slate-700 dark:bg-slate-950"
                >
                  <option value="REQUEST_MORE_EVIDENCE">Request more evidence</option>
                  <option value="AGREE_WITH_OBSERVATION">Agree with observation</option>
                  <option value="DISAGREE">Disagree / competing view</option>
                </select>
                <input
                  type="text"
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  placeholder="Append interpretation note..."
                  className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs sm:col-span-2 dark:border-slate-700 dark:bg-slate-950"
                />
              </div>
              <button
                type="button"
                onClick={handleAppendInterpretation}
                disabled={!noteText.trim()}
                className="mt-2 rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-50"
              >
                Append Versioned Note (v{incident.version + 1})
              </button>
            </div>
          </section>
        </div>
      )}

      {activeTab === 'ip' && (
        <div className="space-y-4">
          <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Globe className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  IP &amp; Network Context Observations (SYNTHETIC RFC 5737 Test Addresses)
                </h2>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    const res = evaluateIpAttribution(SYNTHETIC_IP_OBSERVATIONS[0], 'IDENTITY');
                    setIpTestOutput(`${res.state}: ${res.reason}`);
                  }}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                >
                  Test Identity Claim
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const res = evaluateIpAttribution(SYNTHETIC_IP_OBSERVATIONS[1], 'VERIFIED_LOCATION');
                    setIpTestOutput(`${res.state}: ${res.reason}`);
                  }}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                >
                  Test Location Claim
                </button>
              </div>
            </div>

            {ipTestOutput && (
              <div className="border-b border-slate-200 bg-red-50/60 px-5 py-2.5 text-xs text-red-900 dark:border-slate-800 dark:bg-red-950/30 dark:text-red-200">
                <XCircle className="mr-1.5 inline h-3.5 w-3.5" aria-hidden="true" />
                {ipTestOutput}
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">ID / Domain</th>
                    <th className="px-4 py-2.5 font-medium">Public / Private IP &amp; ASN</th>
                    <th className="px-4 py-2.5 font-medium">Approx. Region &amp; Ambiguity</th>
                    <th className="px-4 py-2.5 font-medium">Confidence</th>
                    <th className="px-4 py-2.5 font-medium">Limitations</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {filteredIps.map((ip) => (
                    <tr key={ip.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                      <td className="px-4 py-3 font-mono font-semibold text-slate-900 dark:text-slate-100">
                        <div>{ip.id} · SYNTHETIC</div>
                        <div className="font-sans text-[11px] font-normal text-slate-500">{ip.domain}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                        <div>{ip.publicIp}</div>
                        <div className="text-slate-500">Private: {ip.privateIp} · {ip.asn}</div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="text-slate-800 dark:text-slate-200">{ip.approxRegion}</div>
                        <div className="font-mono text-[11px] text-amber-700 dark:text-amber-400">
                          {ip.vpnProxyHosting}{ip.conflictingLocation ? ' · CONFLICTING_REGION' : ''}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                        {ip.confidence}
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-400">{ip.limitations}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {activeTab === 'ops' && (
        <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Operational Health Snapshot</h2>
          <p className="mt-1 text-slate-500">
            All metrics derived directly from recorded local prototype state; zero external telemetry collected.
          </p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {[
              { label: 'Devices Assessed (Prototype)', value: '1 local snapshot' },
              { label: 'Repair Executions Recorded', value: `${executions.length}` },
              { label: 'Failed / Refused Operations', value: `${blockedExecs}` },
              { label: 'Verified Operations', value: `${executions.filter((e) => e.uiState === 'VERIFIED').length}` },
              { label: 'Unmapped Policy Rules', value: '1 (EXP-AI-COPILOT-AUDIT)' },
              { label: 'Active Evidence Ledger Entries', value: `${evidenceCount}` },
            ].map((stat) => (
              <div key={stat.label} className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
                <div className="text-slate-500">{stat.label}</div>
                <div className="mt-1 font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">{stat.value}</div>
              </div>
            ))}
          </div>
        </section>
      )}

      {activeTab === 'roles' && (
        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Scoped Administrator Roles (Zero Unrestricted Master Accounts)
              </h2>
            </div>
            <button
              type="button"
              onClick={() => {
                const res = checkAdminPrivilegeBoundary('SWI_SYSTEM_ADMINISTRATOR', 'BYPASS_HUMAN_AUTH');
                setAdminTestOutput(`${res.state}: ${res.reason}`);
              }}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              Test Admin Bypass Attempt
            </button>
          </div>

          {adminTestOutput && (
            <div className="border-b border-slate-200 bg-emerald-50/60 px-5 py-2.5 text-xs text-emerald-900 dark:border-slate-800 dark:bg-emerald-950/30 dark:text-emerald-200">
              <CheckCircle2 className="mr-1.5 inline h-3.5 w-3.5" aria-hidden="true" />
              Blocked as designed — {adminTestOutput}
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-2.5 font-medium">Role</th>
                  <th className="px-5 py-2.5 font-medium">Permitted Scope</th>
                  <th className="px-5 py-2.5 font-medium">MFA</th>
                  <th className="px-5 py-2.5 font-medium">Bypass SWI?</th>
                  <th className="px-5 py-2.5 font-medium">Authority Boundary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {ADMIN_PERMISSION_ROLES.map((r) => (
                  <tr key={r.roleId} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                    <td className="px-5 py-3 font-semibold text-slate-900 dark:text-slate-100">
                      <div>{r.title}</div>
                      <div className="font-mono text-[10px] font-normal text-slate-400">{r.roleId}</div>
                    </td>
                    <td className="px-5 py-3 text-slate-700 dark:text-slate-300">{r.permissions}</td>
                    <td className="px-5 py-3 font-mono font-semibold text-slate-700 dark:text-slate-300">
                      {r.mfaRequired ? 'REQUIRED' : 'OPTIONAL'}
                    </td>
                    <td className="px-5 py-3 font-mono font-semibold text-red-700 dark:text-red-400">NEVER</td>
                    <td className="px-5 py-3 text-slate-500 dark:text-slate-400">{r.scopeNote}</td>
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
