import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Laptop,
  Monitor,
  MonitorPlay,
  ShieldAlert,
  ShieldCheck,
  Square,
  Volume2,
  VolumeX,
} from 'lucide-react';
import type { AgentConnectionState, AgentHealthResponse, EvidenceEntry } from '@/src/types/swi';

interface WindowsWorkspaceViewProps {
  agentState: AgentConnectionState;
  agentHealth: AgentHealthResponse | null;
  evidence: EvidenceEntry[];
  onOpenAgentPairing: () => void;
  onDisconnectAgent: () => void;
}

type CaptureScope = 'SWI_WINDOW_ONLY' | 'FULL_DESKTOP';
type ActivityFilter = 'ALL' | 'JOE' | 'ALITA' | 'SWI';

interface WorkspaceLogItem {
  id: string;
  actor: 'JOE' | 'ALITA' | 'SWI';
  timestamp: string;
  label: string;
  detail: string;
}

function classifyEvidenceActor(entry: EvidenceEntry): 'JOE' | 'ALITA' | 'SWI' {
  if (
    entry.eventType === 'AUTHORIZATION_ISSUED' ||
    entry.eventType === 'AUTHORIZATION_BLOCKED' ||
    entry.eventType === 'POLICY_CHECK' ||
    entry.eventType === 'AI_PROPOSAL_EVALUATED'
  ) {
    return 'JOE';
  }
  if (entry.eventType === 'DISCOVERY' || entry.eventType === 'FINDING' || entry.module === 'CEK') {
    return 'ALITA';
  }
  return 'SWI';
}

export function WindowsWorkspaceView({
  agentState,
  agentHealth,
  evidence,
  onOpenAgentPairing,
  onDisconnectAgent,
}: WindowsWorkspaceViewProps) {
  const isVerified = agentState === 'PAIRED_VERIFIED' && Boolean(agentHealth);

  const [showDeviceInfo, setShowDeviceInfo] = useState(false);
  const [showVolumePanel, setShowVolumePanel] = useState(false);
  const [volumeAuthorized, setVolumeAuthorized] = useState(false);
  const [volumeLevel, setVolumeLevel] = useState(50);
  const [volumeMuted, setVolumeMuted] = useState(false);
  const [volumeNotice, setVolumeNotice] = useState<string | null>(null);

  const [captureScope, setCaptureScope] = useState<CaptureScope>('SWI_WINDOW_ONLY');
  const [streamActive, setStreamActive] = useState(false);
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [activityFilter, setActivityFilter] = useState<ActivityFilter>('ALL');
  const [workspaceLogs, setWorkspaceLogs] = useState<WorkspaceLogItem[]>([]);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  const appendWorkspaceLog = (actor: 'JOE' | 'ALITA' | 'SWI', label: string, detail: string) => {
    setWorkspaceLogs((prev) => [
      {
        id: `ws-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        actor,
        timestamp: new Date().toISOString(),
        label,
        detail,
      },
      ...prev.slice(0, 29),
    ]);
  };

  const stopScreenCapture = (logStop = true) => {
    const stream = streamRef.current;
    if (stream) {
      stream.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    if (streamActive) {
      setStreamActive(false);
      if (logStop) {
        appendWorkspaceLog('SWI', 'STOPPED_BY_USER', 'Local screen capture stream stopped and tracks released.');
      }
    }
  };

  useEffect(() => {
    return () => {
      const stream = streamRef.current;
      if (stream) {
        stream.getTracks().forEach((track) => track.stop());
        streamRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!isVerified) {
      setVolumeAuthorized(false);
    }
  }, [isVerified]);

  const handleStartScreenCapture = async () => {
    setCaptureError(null);
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getDisplayMedia !== 'function') {
      setCaptureError('This browser does not support local screen capture (getDisplayMedia).');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getDisplayMedia({
        video: {
          displaySurface: captureScope === 'FULL_DESKTOP' ? 'monitor' : 'window',
        } as MediaTrackConstraints,
        audio: false,
      });
      streamRef.current = stream;
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play().catch(() => undefined);
      }
      const [track] = stream.getVideoTracks();
      if (track) {
        track.addEventListener('ended', () => {
          streamRef.current = null;
          if (videoRef.current) {
            videoRef.current.srcObject = null;
          }
          setStreamActive(false);
          appendWorkspaceLog('SWI', 'CAPTURE_ENDED', 'Local screen share ended by browser or device owner.');
        });
      }
      setStreamActive(true);
      appendWorkspaceLog(
        'ALITA',
        'LOCAL_PREVIEW_ACTIVE',
        `User consented to local-only screen capture (${captureScope === 'FULL_DESKTOP' ? 'Full Windows Desktop' : 'SWI Window Only'}). Zero video uploaded.`,
      );
    } catch {
      setCaptureError('Screen capture was cancelled or blocked by browser permissions.');
      appendWorkspaceLog('JOE', 'CAPTURE_NOT_STARTED', 'Local screen preview cancelled or permission not granted.');
    }
  };

  const handleStopButton = () => {
    if (streamActive) {
      stopScreenCapture(true);
    } else {
      appendWorkspaceLog('SWI', 'STOP_REQUESTED', 'No active local capture or cancellable operation was running.');
    }
    setVolumeNotice(null);
  };

  const handleWindowsButton = () => {
    if (isVerified) {
      setShowDeviceInfo((prev) => !prev);
    } else {
      onOpenAgentPairing();
    }
  };

  const handleVolumeApply = () => {
    if (!isVerified || !volumeAuthorized) {
      setVolumeNotice('Blocked: Requires a verified Windows agent and explicit volume-control authorization.');
      appendWorkspaceLog('JOE', 'VOLUME_REFUSED', 'Volume change refused because device binding or authorization is missing.');
      return;
    }
    setVolumeNotice(
      'Not supported by current local agent v0.2.0: no allowlisted Windows audio adapter is installed yet. Volume was NOT changed.',
    );
    appendWorkspaceLog(
      'SWI',
      'AUDIO_ADAPTER_MISSING',
      `Requested ${volumeMuted ? 'Mute' : `${volumeLevel}%`} — honestly refused because no Windows audio adapter is registered.`,
    );
  };

  const combinedActivity = useMemo<WorkspaceLogItem[]>(() => {
    const mappedEvidence: WorkspaceLogItem[] = evidence
      .slice(0, 20)
      .map((entry) => ({
        id: entry.id,
        actor: classifyEvidenceActor(entry),
        timestamp: entry.timestamp,
        label: entry.eventType,
        detail: entry.summary,
      }));
    const all = [...workspaceLogs, ...mappedEvidence].sort((a, b) =>
      b.timestamp.localeCompare(a.timestamp),
    );
    if (activityFilter === 'ALL') return all;
    return all.filter((item) => item.actor === activityFilter);
  }, [activityFilter, evidence, workspaceLogs]);

  return (
    <div className="space-y-5">
      {/* Workspace Header & Action Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-md bg-[#0F4C81] text-white">
            <Laptop className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-base font-bold text-slate-900 dark:text-slate-100">
                SWI · Windows Device
              </h1>
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                  isVerified
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                    : 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
                }`}
              >
                {isVerified ? 'LOCAL AGENT VERIFIED' : 'Illustrative preview'}
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Live Windows Device Workspace — honest status, consent-gated local preview, and human-controlled Stop.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleWindowsButton}
            className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-semibold transition-colors ${
              isVerified
                ? 'border-emerald-300 bg-emerald-50 text-emerald-900 hover:bg-emerald-100 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100'
            }`}
          >
            <Monitor className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Windows</span>
            <span className="font-mono text-[10px] opacity-75">
              {isVerified ? 'Connected' : 'Device connection'}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setShowVolumePanel((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          >
            {volumeMuted ? (
              <VolumeX className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
            ) : (
              <Volume2 className="h-3.5 w-3.5 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            )}
            <span>Volume</span>
            <span className="font-mono text-[10px] opacity-75">Audio control</span>
          </button>

          <button
            type="button"
            onClick={handleStopButton}
            className="inline-flex items-center gap-1.5 rounded-md border border-red-300 bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-700 dark:border-red-800"
          >
            <Square className="h-3 w-3 fill-current" aria-hidden="true" />
            <span>Stop</span>
          </button>
        </div>
      </div>

      {/* Connected Windows Device Popover Card */}
      {showDeviceInfo && isVerified && agentHealth && (
        <section className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-emerald-200 bg-emerald-50/70 p-4 text-xs text-emerald-950 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200">
          <div className="space-y-1">
            <div className="font-semibold">
              Connected Device: {agentHealth.hostname} ({agentHealth.deviceId})
            </div>
            <div className="font-mono text-[11px]">
              {agentHealth.platform} {agentHealth.osVersion} · {agentHealth.architecture} · Data transmission:{' '}
              {agentHealth.dataTransmission}
            </div>
          </div>
          <button
            type="button"
            onClick={() => {
              onDisconnectAgent();
              setShowDeviceInfo(false);
              appendWorkspaceLog('SWI', 'AGENT_DISCONNECTED', 'Local Windows agent session disconnected by owner.');
            }}
            className="rounded-md border border-emerald-400 bg-white px-3 py-1.5 font-semibold text-emerald-900 hover:bg-emerald-100 dark:border-emerald-800 dark:bg-slate-900 dark:text-emerald-200"
          >
            Disconnect Windows Device
          </button>
        </section>
      )}

      {/* Volume Audio Control Drawer */}
      {showVolumePanel && (
        <section className="rounded-lg border border-slate-200 bg-white p-4 text-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Windows Master Volume
              </h2>
              <p className="text-slate-500">
                Current level:{' '}
                <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
                  NOT_OBSERVABLE
                </span>{' '}
                (no live Windows audio adapter connected).
              </p>
            </div>
            <label className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={volumeAuthorized}
                disabled={!isVerified}
                onChange={(e) => setVolumeAuthorized(e.target.checked)}
                className="rounded border-slate-300 disabled:opacity-50"
              />
              Authorize audio control (requires paired agent)
            </label>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-3">
            <input
              type="range"
              min={0}
              max={100}
              value={volumeLevel}
              disabled={!isVerified || !volumeAuthorized}
              onChange={(e) => setVolumeLevel(Number(e.target.value))}
              aria-label="Target Windows master volume percentage"
              className="w-48 disabled:opacity-40"
            />
            <span className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
              {volumeMuted ? 'MUTED' : `${volumeLevel}%`}
            </span>
            <button
              type="button"
              disabled={!isVerified || !volumeAuthorized}
              onClick={() => setVolumeMuted((m) => !m)}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 font-semibold text-slate-700 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              {volumeMuted ? 'Unmute' : 'Mute'}
            </button>
            <button
              type="button"
              onClick={handleVolumeApply}
              className="rounded-md bg-[#0F4C81] px-3 py-1 font-semibold text-white hover:bg-[#0c3d68]"
            >
              Request Audio Change
            </button>
          </div>

          {volumeNotice && (
            <div className="mt-3 rounded-md border border-amber-200 bg-amber-50/70 px-3 py-2 text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
              {volumeNotice}
            </div>
          )}
        </section>
      )}

      {/* Main Split: Live Device Window + Activity Panel */}
      <div className="grid gap-5 lg:grid-cols-[1fr_340px]">
        {/* Live Device Window */}
        <section className="flex flex-col overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2.5 dark:border-slate-800 dark:bg-slate-950">
            <div className="flex items-center gap-2">
              <span className="font-semibold text-xs text-slate-900 dark:text-slate-100">
                Live device window
              </span>
              <span className="rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
                LOCAL VIEW
              </span>
              <span
                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                  streamActive
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                    : 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
                }`}
              >
                {streamActive ? 'CONSENTED_SCREEN_CAPTURE' : 'Illustrative only'}
              </span>
            </div>

            <div className="flex items-center gap-1.5 text-[11px]">
              <button
                type="button"
                onClick={() => setCaptureScope('SWI_WINDOW_ONLY')}
                className={`rounded px-2 py-0.5 font-medium ${
                  captureScope === 'SWI_WINDOW_ONLY'
                    ? 'bg-[#0F4C81] text-white'
                    : 'text-slate-600 hover:bg-slate-200/70 dark:text-slate-400 dark:hover:bg-slate-800'
                }`}
              >
                SWI Window Only
              </button>
              <button
                type="button"
                onClick={() => setCaptureScope('FULL_DESKTOP')}
                className={`rounded px-2 py-0.5 font-medium ${
                  captureScope === 'FULL_DESKTOP'
                    ? 'bg-[#0F4C81] text-white'
                    : 'text-slate-600 hover:bg-slate-200/70 dark:text-slate-400 dark:hover:bg-slate-800'
                }`}
              >
                Full Windows Desktop
              </button>
            </div>
          </div>

          {streamActive ? (
            <div className="relative bg-slate-950">
              <video
                ref={videoRef}
                autoPlay
                playsInline
                muted
                className="aspect-video w-full object-contain"
              />
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 bg-slate-900 px-4 py-2 text-[11px] text-slate-300">
                <span className="font-mono">
                  LOCAL_ONLY · ZERO_UPLOAD · SCOPE: {captureScope}
                </span>
                <button
                  type="button"
                  onClick={() => stopScreenCapture(true)}
                  className="inline-flex items-center gap-1.5 rounded bg-red-600 px-2.5 py-1 font-semibold text-white hover:bg-red-700"
                >
                  <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                  Stop Capture
                </button>
              </div>
            </div>
          ) : (
            <div className="flex flex-1 flex-col justify-between p-6">
              <div>
                <h2 className="text-xl font-bold text-slate-900 dark:text-slate-100">
                  Windows Workspace
                </h2>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                  Device:{' '}
                  <span className="font-medium text-slate-900 dark:text-slate-100">
                    {isVerified && agentHealth
                      ? `${agentHealth.hostname} (${agentHealth.deviceId})`
                      : 'Awaiting verified connection'}
                  </span>
                </p>

                <div className="mt-5 grid gap-3 sm:grid-cols-3">
                  <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
                    <div className="text-xs font-medium text-slate-500">Agent</div>
                    <div
                      className={`mt-1 flex items-center gap-1.5 font-mono text-xs font-bold ${
                        isVerified ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-700 dark:text-amber-400'
                      }`}
                    >
                      {isVerified ? (
                        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                      ) : (
                        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      {isVerified ? 'VERIFIED' : 'NOT VERIFIED'}
                    </div>
                  </div>

                  <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
                    <div className="text-xs font-medium text-slate-500">Execution</div>
                    <div
                      className={`mt-1 font-mono text-xs font-bold ${
                        isVerified ? 'text-sky-700 dark:text-sky-400' : 'text-slate-700 dark:text-slate-300'
                      }`}
                    >
                      {isVerified ? 'ALLOWLIST_ONLY' : 'NOT ENABLED'}
                    </div>
                  </div>

                  <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
                    <div className="text-xs font-medium text-slate-500">SWI authority</div>
                    <div
                      className={`mt-1 font-mono text-xs font-bold ${
                        isVerified ? 'text-sky-700 dark:text-sky-400' : 'text-red-700 dark:text-red-400'
                      }`}
                    >
                      {isVerified ? 'HUMAN_REQUIRED' : 'NOT GRANTED'}
                    </div>
                  </div>
                </div>

                <div className="mt-5 rounded-md border border-dashed border-slate-300 bg-slate-50/60 p-4 text-xs text-slate-600 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-400">
                  <p className="font-medium text-slate-800 dark:text-slate-200">
                    This is a layout illustration, not a live Windows screen capture.
                  </p>
                  <p className="mt-1">
                    Recommended default: <strong>SWI Window Only</strong> (least privilege, avoids exposing unrelated desktop notifications or personal files). Switch to <strong>Full Windows Desktop</strong> only when explicitly needed.
                  </p>
                </div>

                {captureError && (
                  <div className="mt-3 rounded-md border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
                    {captureError}
                  </div>
                )}
              </div>

              <div className="mt-6 flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => void handleStartScreenCapture()}
                  className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68]"
                >
                  <MonitorPlay className="h-3.5 w-3.5" aria-hidden="true" />
                  Share Local Screen Preview (Consent Required)
                </button>
                {!isVerified && (
                  <button
                    type="button"
                    onClick={onOpenAgentPairing}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                  >
                    Pair Local Windows Agent
                  </button>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Activity Panel: JOE Decisions, ALITA Observations, SWI Execution */}
        <section className="flex flex-col rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-4 py-3 dark:border-slate-800">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Activity Panel
              </h2>
            </div>
            <p className="mt-0.5 text-[11px] text-slate-500">
              JOE decisions · ALITA observations · SWI execution events
            </p>
            <div className="mt-2.5 flex flex-wrap gap-1">
              {(['ALL', 'JOE', 'ALITA', 'SWI'] as ActivityFilter[]).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setActivityFilter(tab)}
                  className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                    activityFilter === tab
                      ? 'bg-[#0F4C81] text-white'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          <div className="max-h-[420px] flex-1 space-y-2 overflow-y-auto p-3">
            {combinedActivity.length === 0 ? (
              <div className="rounded-md border border-dashed border-slate-200 p-4 text-center text-xs text-slate-500 dark:border-slate-800">
                No live events recorded yet. Simulated events are never fabricated here.
              </div>
            ) : (
              combinedActivity.map((item) => (
                <div
                  key={item.id}
                  className="rounded-md border border-slate-200 bg-slate-50 p-2.5 text-[11px] dark:border-slate-800 dark:bg-slate-950"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[9px] font-bold ${
                        item.actor === 'JOE'
                          ? 'bg-sky-100 text-sky-900 dark:bg-sky-950 dark:text-sky-200'
                          : item.actor === 'ALITA'
                          ? 'bg-emerald-100 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-200'
                          : 'bg-slate-200 text-slate-800 dark:bg-slate-800 dark:text-slate-200'
                      }`}
                    >
                      {item.actor}
                    </span>
                    <span className="font-mono text-[9px] text-slate-400">
                      {new Date(item.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <div className="mt-1 font-mono text-[10px] font-semibold text-slate-800 dark:text-slate-200">
                    {item.label}
                  </div>
                  <p className="mt-0.5 text-slate-600 dark:text-slate-400">{item.detail}</p>
                </div>
              ))
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
