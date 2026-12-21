import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Download,
  GitBranch,
  Lock,
  RefreshCw,
  Server,
  Shield,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import {
  buildLiveAssistantAssessment,
  JOE_ALITA_SITUATIONS,
  SWI_SPINE_INTEGRATION_CONTRACT,
  validateSpineContractInvariants,
} from '@/src/data/swiSpineContract';
import { HostingerStarterPanel } from '@/src/components/HostingerStarterPanel';
import { triggerBlobDownload } from '@/src/engine/crypto';
import type { AgentConnectionState, AgentHealthResponse, UxMode } from '@/src/types/swi';

interface AssistantsIntegrationsViewProps {
  uxMode: UxMode;
  agentState: AgentConnectionState;
  agentHealth: AgentHealthResponse | null;
  liveRecordCount: number;
  onOpenAgentPairing: () => void;
  onSwitchToAdmin: () => void;
}

interface ServerIntegrationStatus {
  githubConfigured: boolean;
  hostingerConfigured: boolean;
  adminEmailConfigured: boolean;
  secretStorage: string;
  exposedToDeviceAgent: boolean;
  unapprovedDeployment: string;
  unapprovedGitPush: string;
}

export function AssistantsIntegrationsView({
  uxMode,
  agentState,
  agentHealth,
  liveRecordCount,
  onOpenAgentPairing,
  onSwitchToAdmin,
}: AssistantsIntegrationsViewProps) {
  const [techAccessApproved, setTechAccessApproved] = useState(false);
  const [contractCheckMsg, setContractCheckMsg] = useState<string | null>(null);
  const [integrationStatus, setIntegrationStatus] = useState<ServerIntegrationStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);

  const assessment = buildLiveAssistantAssessment(agentState, agentHealth, liveRecordCount);
  const canViewDevIntegrations = uxMode === 'admin' || (uxMode === 'audit' && techAccessApproved);

  const fetchIntegrationStatus = useCallback(async () => {
    setStatusLoading(true);
    setStatusError(null);
    try {
      const res = await fetch('/api/integrations/status', { headers: { Accept: 'application/json' } });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const contentType = res.headers.get('content-type') || '';
      if (!contentType.includes('application/json')) {
        throw new Error('Server status endpoint unavailable');
      }
      const data = (await res.json()) as ServerIntegrationStatus;
      setIntegrationStatus(data);
    } catch {
      setIntegrationStatus(null);
      setStatusError('Could not read server secret status from /api/integrations/status.');
    } finally {
      setStatusLoading(false);
    }
  }, []);

  useEffect(() => {
    if (canViewDevIntegrations) {
      void fetchIntegrationStatus();
    }
  }, [canViewDevIntegrations, fetchIntegrationStatus]);

  const handleVerifyContract = () => {
    const res = validateSpineContractInvariants();
    setContractCheckMsg(
      res.valid
        ? 'Contract invariants verified: JOE/ALITA cannot authorize or execute directly, Hostinger/GitHub tokens are isolated from the device agent, and unapproved deployments/pushes/cloud uploads are strictly REFUSE.'
        : `Contract violation: ${res.violations.join('; ')}`,
    );
  };

  const handleDownloadContract = () => {
    triggerBlobDownload(
      new Blob([JSON.stringify(SWI_SPINE_INTEGRATION_CONTRACT, null, 2)], { type: 'application/json' }),
      'swi-spine-integration-contract.json',
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            JOE &amp; ALITA Assistants + Governed Integrations
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            JOE and ALITA advise the device owner while bound to the real Windows device state—never replacing human authority or bypassing the SWI kernel.
          </p>
        </div>
        <button
          type="button"
          onClick={onOpenAgentPairing}
          className={`rounded-md border px-3 py-1.5 font-mono text-[11px] font-semibold whitespace-nowrap ${
            assessment.bindingStatus === 'VERIFIED'
              ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
              : 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
          }`}
        >
          BINDING: {assessment.bindingStatus}
        </button>
      </div>

      {/* JOE & ALITA Active Role Cards */}
      <div className="grid gap-5 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
            <div className="flex items-center gap-2.5">
              <UserCheck className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  JOE — Human &amp; Operational Intelligence
                </h2>
                <div className="font-mono text-[10px] text-slate-500">ROLE: HUMAN_AUTHORITY_ASSISTANT</div>
              </div>
            </div>
            <span className="rounded border border-slate-300 bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
              ADVISORY ONLY
            </span>
          </div>
          <p className="mt-3 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
            {assessment.joeBrief}
          </p>
          <div className="mt-4 grid grid-cols-2 gap-2 font-mono text-[11px]">
            <div className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-slate-700 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
              may_explain: true
            </div>
            <div className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-slate-700 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
              may_recommend: true
            </div>
            <div className="rounded border border-red-200 bg-red-50/60 px-2.5 py-1.5 text-red-900 dark:border-red-900/50 dark:bg-red-950/30 dark:text-red-200">
              may_authorize: false
            </div>
            <div className="rounded border border-red-200 bg-red-50/60 px-2.5 py-1.5 text-red-900 dark:border-red-900/50 dark:bg-red-950/30 dark:text-red-200">
              may_execute_directly: false
            </div>
          </div>
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
            <div className="flex items-center gap-2.5">
              <Shield className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  ALITA — Hardware &amp; Runtime Protection
                </h2>
                <div className="font-mono text-[10px] text-slate-500">ROLE: DEVICE_INTEGRITY_ASSISTANT</div>
              </div>
            </div>
            <span className="rounded border border-slate-300 bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
              INTEGRITY MONITOR
            </span>
          </div>
          <p className="mt-3 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
            {assessment.alitaBrief}
          </p>
          <div className="mt-4 grid grid-cols-2 gap-2 font-mono text-[11px]">
            <div className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-slate-700 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
              may_monitor: true
            </div>
            <div className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-slate-700 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
              may_assess: true
            </div>
            <div className="rounded border border-red-200 bg-red-50/60 px-2.5 py-1.5 text-red-900 dark:border-red-900/50 dark:bg-red-950/30 dark:text-red-200">
              may_override_kernel: false
            </div>
            <div className="rounded border border-red-200 bg-red-50/60 px-2.5 py-1.5 text-red-900 dark:border-red-900/50 dark:bg-red-950/30 dark:text-red-200">
              may_execute_directly: false
            </div>
          </div>
        </section>
      </div>

      {/* How JOE and ALITA Work Together */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            JOE &amp; ALITA Collaboration Matrix
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-5 py-2.5 font-medium">Situation</th>
                <th className="px-5 py-2.5 font-medium">JOE</th>
                <th className="px-5 py-2.5 font-medium">ALITA</th>
                <th className="px-5 py-2.5 font-medium">SWI Kernel Boundary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {JOE_ALITA_SITUATIONS.map((row) => (
                <tr key={row.id}>
                  <td className="px-5 py-3 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {row.situation}
                  </td>
                  <td className="px-5 py-3 text-slate-600 dark:text-slate-300">{row.joeAction}</td>
                  <td className="px-5 py-3 text-slate-600 dark:text-slate-300">{row.alitaAction}</td>
                  <td className="px-5 py-3 text-slate-500 dark:text-slate-400">{row.kernelBoundary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Hostinger & GitHub Governed Integrations (Admin-only by default) */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Hostinger &amp; GitHub Development / Deployment Integrations
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Admin-only by default. Credentials are never entered in the browser or sent to the Windows Device Agent.
            </p>
          </div>
          {uxMode === 'admin' && (
            <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={techAccessApproved}
                onChange={(e) => setTechAccessApproved(e.target.checked)}
                className="rounded border-slate-300"
              />
              Allow separately approved Technician / Audit access
            </label>
          )}
        </div>

        {!canViewDevIntegrations ? (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-200 bg-amber-50/70 p-4 text-xs text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
            <div className="flex items-start gap-2.5">
              <Lock className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div>
                <div className="font-semibold">Access Restricted — Admin-Only Default Policy</div>
                <p className="mt-0.5">
                  Hostinger and GitHub deployment controls are restricted to <strong>Governance Admin Mode</strong> by default (with optional separately approved technician access).
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={onSwitchToAdmin}
              className="rounded-md bg-[#0F4C81] px-3 py-1.5 font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
            >
              Open Admin Mode
            </button>
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-950">
              <div className="text-slate-600 dark:text-slate-300">
                Configure <code className="font-mono font-semibold text-slate-900 dark:text-slate-100">GITHUB_TOKEN</code>,{' '}
                <code className="font-mono font-semibold text-slate-900 dark:text-slate-100">HOSTINGER_API_TOKEN</code>, and{' '}
                <code className="font-mono font-semibold text-slate-900 dark:text-slate-100">SWI_ADMIN_EMAIL</code> in{' '}
                <strong>server-side Secrets</strong> (never in the browser, chat, or device agent).
              </div>
              <button
                type="button"
                onClick={() => void fetchIntegrationStatus()}
                disabled={statusLoading}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${statusLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
                Refresh Status
              </button>
            </div>

            {statusError && (
              <div className="rounded-md border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
                {statusError}
              </div>
            )}

            <div className="grid gap-4 md:grid-cols-2">
              <div className="rounded-md border border-slate-200 bg-slate-50 p-4 text-xs dark:border-slate-800 dark:bg-slate-950">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                    <Server className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
                    <span>Hostinger Hosting &amp; Deployment</span>
                  </div>
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                      integrationStatus?.hostingerConfigured
                        ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                        : 'border-slate-300 bg-white text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
                    }`}
                  >
                    {integrationStatus?.hostingerConfigured
                      ? 'CONFIGURED_SERVER_SIDE'
                      : 'NOT_CONFIGURED_IN_SECRETS'}
                  </span>
                </div>
                <p className="mt-2 text-slate-600 dark:text-slate-400">
                  Read-only proxy at <code className="font-mono">/api/integrations/hostinger/websites</code> gated by server-side{' '}
                  <code className="font-mono">HOSTINGER_API_TOKEN</code> and verified{' '}
                  <code className="font-mono">SWI_ADMIN_EMAIL</code> ({integrationStatus?.adminEmailConfigured ? 'set' : 'not set'}). No browser token input is exposed, and no deployment token is ever forwarded to the paired Windows Device Agent.
                </p>
                <div className="mt-3 font-mono text-[10px] text-slate-500">
                  unapproved_deployment: {integrationStatus?.unapprovedDeployment ?? 'REFUSE'} · secret_storage:{' '}
                  {integrationStatus?.secretStorage ?? 'SERVER_SIDE_ENV'}
                </div>
              </div>

              <div className="rounded-md border border-slate-200 bg-slate-50 p-4 text-xs dark:border-slate-800 dark:bg-slate-950">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                    <GitBranch className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
                    <span>GitHub Source &amp; Release Provenance</span>
                  </div>
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                      integrationStatus?.githubConfigured
                        ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                        : 'border-slate-300 bg-white text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
                    }`}
                  >
                    {integrationStatus?.githubConfigured
                      ? 'CONFIGURED_SERVER_SIDE'
                      : 'NOT_CONFIGURED_IN_SECRETS'}
                  </span>
                </div>
                <p className="mt-2 text-slate-600 dark:text-slate-400">
                  Read-only proxy at <code className="font-mono">/api/integrations/github/repos</code> gated by fine-grained{' '}
                  <code className="font-mono">GITHUB_TOKEN</code> and verified{' '}
                  <code className="font-mono">SWI_ADMIN_EMAIL</code> ({integrationStatus?.adminEmailConfigured ? 'set' : 'not set'}). Explicit human approval is required before any push or release action.
                </p>
                <div className="mt-3 font-mono text-[10px] text-slate-500">
                  unapproved_git_push: {integrationStatus?.unapprovedGitPush ?? 'REFUSE'} · exposed_to_device_agent:{' '}
                  {String(integrationStatus?.exposedToDeviceAgent ?? false)}
                </div>
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Hostinger-Ready SWI Starter Package (Zero secrets — inspect, verify & download ZIP) */}
      <HostingerStarterPanel />

      {/* Locked Governance Contract JSON */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              SWI Spine Integration Contract
            </h2>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleVerifyContract}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              Verify Invariants
            </button>
            <button
              type="button"
              onClick={handleDownloadContract}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-3 py-1.5 font-semibold text-white hover:bg-[#0c3d68]"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Download Contract JSON
            </button>
          </div>
        </div>

        {contractCheckMsg && (
          <div className="mt-3 rounded-md border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200">
            {contractCheckMsg}
          </div>
        )}

        <pre className="mt-3 max-h-72 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
          {JSON.stringify(SWI_SPINE_INTEGRATION_CONTRACT, null, 2)}
        </pre>
      </section>
    </div>
  );
}
