import { useState } from 'react';
import {
  CheckCircle2,
  Download,
  Laptop,
  Link2,
  Play,
  RefreshCw,
  ShieldAlert,
  Smartphone,
  Unplug,
  Wrench,
} from 'lucide-react';
import { buildWindowsAgentZipBlob, TERMUX_PHONE_CHECK_SH } from '@/src/data/windowsAgentBundle';
import { triggerBlobDownload } from '@/src/engine/crypto';
import {
  clearAgentSession,
  DEFAULT_AGENT_URL,
  IMPLEMENTATION_PRIORITIES,
  pairWithLocalAgent,
  probeAgentHealth,
  runLiveAgentDiagnostic,
  runLiveAgentRepair,
} from '@/src/services/deviceAgentClient';
import type {
  AgentConnectionState,
  AgentHealthResponse,
  ExecutionCapabilityStatus,
  SwiDeviceRepairReport,
} from '@/src/types/swi';

interface DeviceAgentViewProps {
  connectionState: AgentConnectionState;
  agentHealth: AgentHealthResponse | null;
  onConnectionChange: (state: AgentConnectionState, health: AgentHealthResponse | null) => void;
  onLogLiveEvidence: (report: SwiDeviceRepairReport) => void;
}

const DIAGNOSTIC_ADAPTERS = [
  { id: 'device_health', label: 'Device Health (PC / Laptop)', scope: 'OS, build, architecture, memory & uptime' },
  { id: 'laptop_battery_health', label: 'Laptop Battery & Power', scope: 'Win32_Battery charge, status & voltage' },
  { id: 'windows_upgrade_check', label: 'App & Package Upgrades', scope: 'winget upgrade read-only inventory' },
  { id: 'defender_status', label: 'Microsoft Defender', scope: 'Real-time, tamper & signature status' },
  { id: 'firewall_profiles', label: 'Windows Firewall', scope: 'Domain, Private & Public profile policies' },
  { id: 'network_diagnostics', label: 'Network Adapters', scope: 'Adapter status & link speed' },
  { id: 'installed_apps', label: 'Applications', scope: 'Installed software inventory (read-only)' },
  { id: 'startup_items', label: 'Startup Items', scope: 'Win32 startup command entries' },
  { id: 'services_status', label: 'Services', scope: 'Stopped Automatic services summary' },
  { id: 'storage_health', label: 'Storage', scope: 'Volume health, filesystem & free capacity' },
  { id: 'recovery_points', label: 'Recovery Points', scope: 'Available restore points (read-only)' },
  { id: 'security_events', label: 'Security Events', scope: 'Event IDs 4625 & 4672 (no credentials)' },
  { id: 'android_usb_check', label: 'Android Phone (USB ADB)', scope: 'Read-only adb devices -l (no root, no writes)' },
];

const REPAIR_ADAPTERS = [
  {
    id: 'defender_quick_scan',
    label: 'Microsoft Defender Quick Scan',
    policyId: 'MS-DOC-DEFENDER-STATUS',
    elevation: 'Standard or Admin',
    note: 'Runs Start-MpScan -ScanType QuickScan and marks verification PENDING until Defender status re-check.',
  },
  {
    id: 'dism_scanhealth',
    label: 'DISM Component Store ScanHealth',
    policyId: 'MS-DOC-DISM-REPAIR',
    elevation: 'Elevated Admin required',
    note: 'Runs dism.exe /Online /Cleanup-Image /ScanHealth without modifying files.',
  },
  {
    id: 'dism_restorehealth',
    label: 'DISM RestoreHealth (System Repair)',
    policyId: 'MS-DOC-DISM-REPAIR',
    elevation: 'Elevated Admin required',
    note: 'Runs dism.exe /Online /Cleanup-Image /RestoreHealth using documented Windows servicing.',
  },
  {
    id: 'sfc_scannow',
    label: 'System File Checker (sfc /scannow)',
    policyId: 'MS-DOC-SFC-SCANNOW',
    elevation: 'Elevated Admin required',
    note: 'Verifies and repairs protected Windows system files using documented sfc.exe.',
  },
  {
    id: 'winget_upgrade_approved',
    label: 'Approved App Upgrades (winget)',
    policyId: 'MS-DOC-WINGET-UPGRADE',
    elevation: 'Standard or Admin',
    note: 'Upgrades pending Windows packages discovered by winget upgrade after explicit human AUTHORIZE.',
  },
];

function statusStyle(status: ExecutionCapabilityStatus): string {
  switch (status) {
    case 'VERIFIED':
      return 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200';
    case 'EXECUTABLE':
    case 'EXECUTING':
      return 'border-sky-300 bg-sky-50 text-sky-900 dark:border-sky-800 dark:bg-sky-950/40 dark:text-sky-200';
    case 'FAILED':
      return 'border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200';
    case 'AUTHORIZATION_REQUIRED':
      return 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200';
    default:
      return 'border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300';
  }
}

export function DeviceAgentView({
  connectionState,
  agentHealth,
  onConnectionChange,
  onLogLiveEvidence,
}: DeviceAgentViewProps) {
  const [agentUrl, setAgentUrl] = useState(DEFAULT_AGENT_URL);
  const [pairingCode, setPairingCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [adapterStates, setAdapterStates] = useState<Record<string, ExecutionCapabilityStatus>>({});
  const [reports, setReports] = useState<SwiDeviceRepairReport[]>([]);
  const [latestOutput, setLatestOutput] = useState<{ title: string; text: string } | null>(null);

  const [pendingRepairId, setPendingRepairId] = useState<string | null>(null);
  const [confirmPhrase, setConfirmPhrase] = useState('');

  const isPaired = connectionState === 'PAIRED_VERIFIED' && agentHealth !== null;

  const handleProbe = async () => {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const health = await probeAgentHealth(agentUrl);
      onConnectionChange(isPaired ? 'PAIRED_VERIFIED' : 'DISCONNECTED', health);
      setStatusMessage(`Local agent responded on ${agentUrl} (${health.platform} ${health.osVersion}). Enter the pairing code to bind this browser session.`);
    } catch (err) {
      onConnectionChange('UNREACHABLE', null);
      setErrorMessage(
        err instanceof Error
          ? `${err.message} No live agent was detected on loopback; diagnostics remain NOT_OBSERVABLE until paired.`
          : 'Local agent is unreachable.',
      );
    } finally {
      setBusy(false);
    }
  };

  const handlePair = async () => {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    onConnectionChange('PAIRING', agentHealth);
    try {
      const { health } = await pairWithLocalAgent(agentUrl, pairingCode);
      onConnectionChange('PAIRED_VERIFIED', health);
      setPairingCode('');
      setStatusMessage(`Paired cleanly to ${health.hostname} (${health.deviceId}). Diagnostic traffic stays strictly on loopback.`);
    } catch (err) {
      onConnectionChange('AUTH_FAILED', agentHealth);
      setErrorMessage(err instanceof Error ? err.message : 'Pairing failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleDisconnect = () => {
    clearAgentSession();
    onConnectionChange('DISCONNECTED', null);
    setStatusMessage('Disconnected from local SWI Device Agent. Session token cleared from memory.');
    setErrorMessage(null);
  };

  const handleDownloadAgent = () => {
    triggerBlobDownload(buildWindowsAgentZipBlob(), 'swi-multi-device-agent-v0.2.0.zip');
    setStatusMessage('Downloaded swi-multi-device-agent-v0.2.0.zip (PC, Laptop, Android ADB + Termux). Extract locally and run start-agent.ps1 on Windows 11.');
  };

  const handleDownloadTermux = () => {
    triggerBlobDownload(
      new Blob([TERMUX_PHONE_CHECK_SH], { type: 'text/x-shellscript;charset=utf-8' }),
      'swi-phone-termux-check.sh',
    );
    setStatusMessage('Downloaded swi-phone-termux-check.sh for Android (Termux, zero root, local JSON report + SHA-256).');
  };

  const handleRunDiagnostic = async (adapterId: string) => {
    setErrorMessage(null);
    setAdapterStates((prev) => ({ ...prev, [adapterId]: 'EXECUTING' }));
    try {
      const result = await runLiveAgentDiagnostic(adapterId);
      setAdapterStates((prev) => ({ ...prev, [adapterId]: result.status }));
      setReports((prev) => [result.report, ...prev]);
      setLatestOutput({ title: `${adapterId} (${result.status})`, text: result.outputPreview || result.error || 'No output.' });
      onLogLiveEvidence(result.report);
      if (!result.ok && result.error) setErrorMessage(result.error);
    } catch (err) {
      setAdapterStates((prev) => ({ ...prev, [adapterId]: 'FAILED' }));
      setErrorMessage(err instanceof Error ? err.message : 'Live diagnostic failed.');
    }
  };

  const handleExecuteRepair = async (repairId: string, policyId: string) => {
    setErrorMessage(null);
    setAdapterStates((prev) => ({ ...prev, [repairId]: 'EXECUTING' }));
    try {
      const result = await runLiveAgentRepair({
        operationId: repairId,
        target: agentHealth?.hostname || 'LOCAL_WINDOWS_HOST',
        policyId,
        humanConfirmed: true,
        confirmationPhrase: confirmPhrase,
      });
      setAdapterStates((prev) => ({ ...prev, [repairId]: result.status }));
      setReports((prev) => [result.report, ...prev]);
      setLatestOutput({ title: `${repairId} (${result.status})`, text: result.outputPreview || result.error || 'No output.' });
      onLogLiveEvidence(result.report);
      setPendingRepairId(null);
      setConfirmPhrase('');
      if (!result.ok && result.error) setErrorMessage(result.error);
    } catch (err) {
      setAdapterStates((prev) => ({ ...prev, [repairId]: 'FAILED' }));
      setErrorMessage(err instanceof Error ? err.message : 'Repair refused or failed.');
    }
  };

  const implementedCount = IMPLEMENTATION_PRIORITIES.filter((i) => i.status === 'IMPLEMENTED_IN_APP').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            SWI Multi-Device Agent — PC, Laptop &amp; Phone
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Connect this web app to real Windows 11 PCs, laptops, and Android phones (USB ADB / Termux). When disconnected, operations strictly report <span className="font-mono font-semibold">NOT_OBSERVABLE</span>—never simulated success.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={handleDownloadTermux}
            className="inline-flex items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          >
            <Smartphone className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            Android Termux Script
          </button>
          <button
            type="button"
            onClick={handleDownloadAgent}
            className="inline-flex items-center gap-2 rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            Download Agent v0.2 ZIP
          </button>
        </div>
      </div>

      {/* Multi-Device Honest Support Matrix */}
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
        {[
          { title: 'Windows 11 PC', status: isPaired ? 'EXECUTABLE' as const : 'NOT_OBSERVABLE' as const, detail: '11 read-only diagnostics + 5 authorized repairs/upgrades via local agent.' },
          { title: 'Windows 11 Laptop', status: isPaired ? 'EXECUTABLE' as const : 'NOT_OBSERVABLE' as const, detail: 'Includes Win32_Battery power health + winget upgrade inventory.' },
          { title: 'Android Phone', status: 'EXECUTABLE' as const, detail: 'USB read-only ADB check or standalone Termux script (zero root).' },
          { title: 'iPhone / iOS', status: 'NOT_SUPPORTED' as const, detail: 'Apple sandboxing restricts third-party OS repair; use official iOS updates.' },
        ].map((card) => (
          <div key={card.title} className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-slate-900 dark:text-slate-100">{card.title}</span>
              <span className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold ${statusStyle(card.status)}`}>
                {card.status}
              </span>
            </div>
            <p className="mt-1.5 text-[11px] text-slate-500">{card.detail}</p>
          </div>
        ))}
      </section>

      {/* Pairing Panel */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <Laptop className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Authenticated Local Loopback Pairing
            </h2>
          </div>
          <span
            className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
              isPaired
                ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                : connectionState === 'UNREACHABLE' || connectionState === 'AUTH_FAILED'
                ? 'border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200'
                : 'border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300'
            }`}
          >
            {connectionState}
          </span>
        </div>

        <div className="mt-4 grid gap-4 md:grid-cols-2">
          <div>
            <label htmlFor="swi-agent-url" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Local Agent Loopback URL (127.0.0.1 / localhost only)
            </label>
            <input
              id="swi-agent-url"
              type="text"
              value={agentUrl}
              onChange={(e) => setAgentUrl(e.target.value)}
              disabled={isPaired}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 disabled:bg-slate-100 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="swi-pairing-code" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              One-Time Pairing Code (from agent console)
            </label>
            <input
              id="swi-pairing-code"
              type="text"
              value={pairingCode}
              onChange={(e) => setPairingCode(e.target.value)}
              disabled={isPaired}
              placeholder="e.g. A1B2C3D4E5F6"
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs uppercase text-slate-900 disabled:bg-slate-100 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          {!isPaired ? (
            <>
              <button
                type="button"
                onClick={() => void handleProbe()}
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                Check Agent Health
              </button>
              <button
                type="button"
                onClick={() => void handlePair()}
                disabled={busy || !pairingCode.trim()}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-3 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-50"
              >
                <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
                Pair Local Agent
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={handleDisconnect}
              className="inline-flex items-center gap-1.5 rounded-md border border-red-300 bg-red-50 px-3 py-2 text-xs font-semibold text-red-900 hover:bg-red-100 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200"
            >
              <Unplug className="h-3.5 w-3.5" aria-hidden="true" />
              Disconnect &amp; Clear Token
            </button>
          )}
        </div>

        {statusMessage && (
          <div className="mt-3 rounded-md border border-sky-200 bg-sky-50/70 px-3 py-2 text-xs text-sky-900 dark:border-sky-900/60 dark:bg-sky-950/30 dark:text-sky-200">
            {statusMessage}
          </div>
        )}
        {errorMessage && (
          <div className="mt-3 flex items-start gap-2 rounded-md border border-red-200 bg-red-50/80 px-3 py-2 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
            <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{errorMessage}</span>
          </div>
        )}

        {agentHealth && (
          <div className="mt-4 grid gap-2 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs sm:grid-cols-4 dark:border-slate-800 dark:bg-slate-950">
            <div>
              <div className="text-slate-500">Device ID</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">{agentHealth.deviceId}</div>
            </div>
            <div>
              <div className="text-slate-500">Hostname</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">{agentHealth.hostname}</div>
            </div>
            <div>
              <div className="text-slate-500">OS / Arch</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {agentHealth.platform} {agentHealth.osVersion} ({agentHealth.architecture})
              </div>
            </div>
            <div>
              <div className="text-slate-500">Data Transmission</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {agentHealth.dataTransmission}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Diagnostic Adapters Matrix */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Real Read-Only Diagnostic Adapters ({DIAGNOSTIC_ADAPTERS.length} Modules — PC / Laptop / Android)
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Status reflects real agent connectivity—zero fabricated results when disconnected.
          </p>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {DIAGNOSTIC_ADAPTERS.map((d) => {
            const state: ExecutionCapabilityStatus = adapterStates[d.id]
              ? adapterStates[d.id]
              : isPaired
              ? 'EXECUTABLE'
              : 'NOT_OBSERVABLE';
            return (
              <div key={d.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs">
                <div className="min-w-0">
                  <div className="font-semibold text-slate-900 dark:text-slate-100">{d.label}</div>
                  <div className="text-slate-500">{d.scope}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${statusStyle(state)}`}>
                    {state}
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleRunDiagnostic(d.id)}
                    disabled={state === 'EXECUTING'}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                  >
                    <Play className="h-3 w-3" aria-hidden="true" />
                    Run
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Approved Live Repairs */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Allowlisted Windows Repair Adapters (Human Authorization Required)
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-500">
            Repairs require pairing and typing <span className="font-mono font-semibold">AUTHORIZE</span>. Verification remains PENDING until post-check succeeds.
          </p>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {REPAIR_ADAPTERS.map((r) => {
            const state: ExecutionCapabilityStatus = adapterStates[r.id]
              ? adapterStates[r.id]
              : isPaired
              ? 'AUTHORIZATION_REQUIRED'
              : 'NOT_OBSERVABLE';
            const isOpen = pendingRepairId === r.id;
            return (
              <div key={r.id} className="px-5 py-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{r.label}</div>
                    <div className="mt-0.5 text-slate-500">
                      {r.note} <span className="font-mono">({r.elevation})</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${statusStyle(state)}`}>
                      {state}
                    </span>
                    <button
                      type="button"
                      disabled={!isPaired || state === 'EXECUTING'}
                      onClick={() => {
                        setPendingRepairId(isOpen ? null : r.id);
                        setConfirmPhrase('');
                      }}
                      className="rounded-md bg-[#0F4C81] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-40"
                    >
                      {isOpen ? 'Cancel' : 'Authorize Repair'}
                    </button>
                  </div>
                </div>
                {isOpen && (
                  <div className="mt-3 flex flex-wrap items-center gap-2 rounded-md border border-amber-200 bg-amber-50/70 p-3 dark:border-amber-900/60 dark:bg-amber-950/30">
                    <span className="text-amber-900 dark:text-amber-200">
                      Type <span className="font-mono font-bold">AUTHORIZE</span> to execute <span className="font-mono">{r.id}</span> locally:
                    </span>
                    <input
                      type="text"
                      value={confirmPhrase}
                      onChange={(e) => setConfirmPhrase(e.target.value)}
                      placeholder="AUTHORIZE"
                      className="w-32 rounded border border-amber-400 bg-white px-2 py-1 font-mono text-xs text-slate-900 dark:bg-slate-950 dark:text-slate-100"
                    />
                    <button
                      type="button"
                      disabled={confirmPhrase.trim() !== 'AUTHORIZE'}
                      onClick={() => void handleExecuteRepair(r.id, r.policyId)}
                      className="rounded bg-amber-700 px-3 py-1 font-semibold text-white hover:bg-amber-800 disabled:opacity-40"
                    >
                      Execute Now
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* Raw Output & Real SWI_DEVICE_REPAIR Records */}
      {latestOutput && (
        <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <h3 className="font-semibold text-slate-900 dark:text-slate-100">Latest Output: {latestOutput.title}</h3>
          <pre className="mt-2 max-h-60 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 whitespace-pre-wrap break-words dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
            {latestOutput.text}
          </pre>
        </section>
      )}

      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Execution Evidence Records (`SWI_DEVICE_REPAIR`) ({reports.length})
            </h2>
            <p className="text-slate-500">Populated strictly from agent responses—never pre-seeded with fake runs.</p>
          </div>
          {reports.length > 0 && (
            <button
              type="button"
              onClick={() =>
                triggerBlobDownload(
                  new Blob([JSON.stringify(reports, null, 2)], { type: 'application/json' }),
                  `swi-device-repair-records-${Date.now()}.json`,
                )
              }
              className="rounded-md border border-slate-300 bg-white px-3 py-1.5 font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              Export JSON
            </button>
          )}
        </div>
        {reports.length === 0 ? (
          <p className="mt-3 text-slate-500">No live execution records yet in this session.</p>
        ) : (
          <pre className="mt-3 max-h-72 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
            {JSON.stringify(reports[0], null, 2)}
          </pre>
        )}
      </section>

      {/* Honest 10-Item Implementation Priorities Tracker */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Web-to-Device Implementation Priorities
            </h2>
            <p className="text-slate-500">
              Honest tracking—implemented in app code is separated from physical Windows 11 host verification.
            </p>
          </div>
          <span className="font-mono font-semibold tabular-nums text-[#0F4C81] dark:text-sky-400">
            {implementedCount} / {IMPLEMENTATION_PRIORITIES.length} in app
          </span>
        </div>
        <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
          {IMPLEMENTATION_PRIORITIES.map((item) => (
            <div key={item.id} className="flex flex-wrap items-start justify-between gap-3 py-2.5">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                  {item.status === 'IMPLEMENTED_IN_APP' && (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" aria-hidden="true" />
                  )}
                  <span className="font-mono text-[11px] text-slate-500">{String(item.id).padStart(2, '0')}</span>
                  <span>{item.title}</span>
                </div>
                <p className="mt-0.5 pl-6 text-slate-500">{item.detail}</p>
              </div>
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold shrink-0 ${
                  item.status === 'IMPLEMENTED_IN_APP'
                    ? 'border-sky-300 bg-sky-50 text-sky-900 dark:border-sky-800 dark:bg-sky-950/40 dark:text-sky-200'
                    : item.status === 'REQUIRES_WINDOWS_HOST'
                    ? 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
                    : 'border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300'
                }`}
              >
                {item.status}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
