import type {
  AgentExecutionResult,
  AgentHealthResponse,
  ImplementationPriorityItem,
  SwiDeviceRepairReport,
} from '@/src/types/swi';

export const DEFAULT_AGENT_URL = 'http://127.0.0.1:47821';

// Strictly held in memory only — never persisted to localStorage or sessionStorage.
let inMemoryPairingToken: string | null = null;
let inMemoryAgentUrl: string = DEFAULT_AGENT_URL;

export function getAgentSessionToken(): string | null {
  return inMemoryPairingToken;
}

export function clearAgentSession(): void {
  inMemoryPairingToken = null;
}

/**
 * Ensures the browser only ever talks to the local loopback interface.
 * Prevents accidentally transmitting device diagnostics or pairing codes to a remote host.
 */
export function validateLoopbackAgentUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl.trim());
  if (parsed.protocol !== 'http:') {
    throw new Error('Local SWI Device Agent connection must use http:// on loopback (127.0.0.1 or localhost).');
  }
  const host = parsed.hostname.toLowerCase();
  if (host !== '127.0.0.1' && host !== 'localhost') {
    throw new Error('Blocked non-loopback address. Device diagnostic traffic must stay on 127.0.0.1 or localhost.');
  }
  return parsed.origin;
}

async function fetchWithTimeout(url: string, init: RequestInit = {}, timeoutMs = 6000): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function probeAgentHealth(rawUrl: string): Promise<AgentHealthResponse> {
  const origin = validateLoopbackAgentUrl(rawUrl);
  const res = await fetchWithTimeout(`${origin}/v1/health`, { method: 'GET' }, 4000);
  if (!res.ok) {
    throw new Error(`Local agent health check returned HTTP ${res.status}.`);
  }
  return (await res.json()) as AgentHealthResponse;
}

export async function pairWithLocalAgent(
  rawUrl: string,
  pairingCode: string,
): Promise<{ token: string; health: AgentHealthResponse }> {
  const origin = validateLoopbackAgentUrl(rawUrl);
  const code = pairingCode.trim();
  if (!code) {
    throw new Error('Enter the one-time pairing code shown in the local SWI Device Agent console.');
  }

  const res = await fetchWithTimeout(
    `${origin}/v1/pair`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingCode: code, origin: window.location.origin }),
    },
    5000,
  );

  if (!res.ok) {
    const err = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(err.error || `Pairing rejected (HTTP ${res.status}).`);
  }

  const data = (await res.json()) as { sessionToken: string; health: AgentHealthResponse };
  if (!data.sessionToken) {
    throw new Error('Agent did not return a session token.');
  }

  inMemoryPairingToken = data.sessionToken;
  inMemoryAgentUrl = origin;
  return { token: data.sessionToken, health: data.health };
}

export async function runLiveAgentDiagnostic(adapterId: string): Promise<AgentExecutionResult> {
  if (!inMemoryPairingToken) {
    const report: SwiDeviceRepairReport = {
      report_type: 'SWI_DEVICE_REPAIR',
      device_binding: 'DISCONNECTED',
      workflow: 'WINDOWS_READONLY_DIAGNOSTIC',
      operation: adapterId.toUpperCase(),
      execution_mode: 'LOCAL',
      policy_status: 'PENDING',
      human_authorization: 'NOT_REQUIRED_READONLY',
      execution_status: 'NOT_EXECUTED',
      verification_status: 'NOT_OBSERVABLE',
      evidence: {
        command_reference: 'NO_AGENT_CONNECTED',
        exit_code: null,
        output_hash: null,
        timestamp: null,
      },
      data_transmission: 'NOT_PERFORMED',
      release_status: 'PROTOTYPE',
    };
    return {
      ok: false,
      status: 'NOT_OBSERVABLE',
      report,
      outputPreview: '',
      error: 'No local SWI Windows Device Agent is paired. Real diagnostics cannot run from the browser alone.',
    };
  }

  const res = await fetchWithTimeout(
    `${inMemoryAgentUrl}/v1/diagnostics/run`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${inMemoryPairingToken}`,
      },
      body: JSON.stringify({
        adapterId,
        nonce: `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`,
      }),
    },
    30_000,
  );

  const data = (await res.json().catch(() => ({}))) as AgentExecutionResult & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Diagnostic request rejected (HTTP ${res.status}).`);
  }
  return data;
}

export async function runLiveAgentRepair(params: {
  operationId: string;
  target: string;
  policyId: string;
  humanConfirmed: boolean;
  confirmationPhrase: string;
}): Promise<AgentExecutionResult> {
  if (!inMemoryPairingToken) {
    throw new Error('Local SWI Windows Device Agent must be paired before requesting any repair.');
  }

  const res = await fetchWithTimeout(
    `${inMemoryAgentUrl}/v1/repairs/execute`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${inMemoryPairingToken}`,
      },
      body: JSON.stringify({
        operationId: params.operationId,
        target: params.target,
        policyId: params.policyId,
        humanConfirmed: params.humanConfirmed,
        confirmationPhrase: params.confirmationPhrase,
        nonce: `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`,
        expiresAtMs: Date.now() + 60_000,
      }),
    },
    90_000,
  );

  const data = (await res.json().catch(() => ({}))) as AgentExecutionResult & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Repair request refused by local SWI agent (HTTP ${res.status}).`);
  }
  return data;
}

export const IMPLEMENTATION_PRIORITIES: ImplementationPriorityItem[] = [
  {
    id: 1,
    title: 'Replace simulated device connection with authenticated Windows agent pairing',
    status: 'IMPLEMENTED_IN_APP',
    detail: 'Loopback-only pairing UI & in-memory bearer session client built; requires running the local agent on Windows 11 to verify live pairing.',
  },
  {
    id: 2,
    title: 'Implement SWI microkernel and kernel as real executable components',
    status: 'IMPLEMENTED_IN_APP',
    detail: 'Executable TS microkernel/kernel in browser AND mirrored JS enforcement inside downloadable agent-server.mjs.',
  },
  {
    id: 3,
    title: 'Implement local Windows service broker and secure IPC',
    status: 'REQUIRES_WINDOWS_HOST',
    detail: 'Downloadable zero-dependency Node.js loopback broker (agent-server.mjs) provided; native Windows Service / named-pipe wrapper pending.',
  },
  {
    id: 4,
    title: 'Connect real Windows diagnostic adapters',
    status: 'REQUIRES_WINDOWS_HOST',
    detail: '10 allowlisted PowerShell read-only adapters built inside agent-server.mjs using execFile (shell: false); untested on a physical Windows 11 host here.',
  },
  {
    id: 5,
    title: 'Implement SWI policy and authorization enforcement',
    status: 'IMPLEMENTED_IN_APP',
    detail: '6-gate formula, nonce replay guard, expiry, and unmapped-operation refusal enforced in both UI and local agent runtime.',
  },
  {
    id: 6,
    title: 'Implement approved repair and recovery adapters',
    status: 'REQUIRES_WINDOWS_HOST',
    detail: 'Allowlisted DISM/SFC/Defender/firewall-rule adapters implemented in agent bundle; requires elevated Windows 11 host execution.',
  },
  {
    id: 7,
    title: 'Implement post-repair verification',
    status: 'IMPLEMENTED_IN_APP',
    detail: 'Agent marks repair verification_status PENDING until the paired post-check command executes and hashes its output.',
  },
  {
    id: 8,
    title: 'Generate reports from actual execution evidence',
    status: 'IMPLEMENTED_IN_APP',
    detail: 'SWI_DEVICE_REPAIR JSON reports populate exit codes, SHA-256 output hashes, and timestamps from real agent runs only.',
  },
  {
    id: 9,
    title: 'Create signed package, JSON schemas and SHA-256 inventory',
    status: 'PENDING_VALIDATION',
    detail: '6 JSON schemas, swi-package.lock.json, README.md, and verified SHA256SUMS exist; external code-signing certificate not yet applied.',
  },
  {
    id: 10,
    title: 'Run offline, security, integration and real-device acceptance tests',
    status: 'PENDING_VALIDATION',
    detail: '36 browser-side deterministic tests run in Testing Suite; real Windows 11 host acceptance run remains pending.',
  },
];
