import { deterministicDigestSync } from '@/src/engine/crypto';
import type { SwiModuleId, SwiState } from '@/src/types/swi';

/**
 * SWI_MICROKERNEL (v0.1.0)
 * Small, isolated trusted core running strictly ABOVE Windows (never modifies Windows NT kernel).
 * Responsibilities:
 * - Strict IPC message validation
 * - Capability-based access control (zero privilege escalation)
 * - Isolation between untrusted/advisory modules and adapter execution
 * - Fail-safe deterministic refusal on malformed or unauthorized requests
 */
export type SwiCapability =
  | 'CAP_READ_DISCOVERY'
  | 'CAP_EVAL_POLICY'
  | 'CAP_REQUEST_REPAIR'
  | 'CAP_WRITE_EVIDENCE'
  | 'CAP_EXPORT_REPORT'
  | 'CAP_NOTIFY'
  | 'CAP_EXEC_ADAPTER';

export interface IpcMessage<TPayload = Record<string, unknown>> {
  messageId: string;
  sender: SwiModuleId | 'UI_CLIENT' | 'UNTRUSTED_PLUGIN';
  recipient: 'SWI_KERNEL' | 'LOCAL_SERVICE_BROKER' | 'EVIDENCE_STORE' | 'UI_CLIENT';
  capability: SwiCapability;
  nonce: string;
  timestamp: string;
  payload: TPayload;
}

export interface MicrokernelDecision {
  accepted: boolean;
  state: SwiState;
  code: 'OK' | 'MALFORMED_ENVELOPE' | 'CAPABILITY_DENIED' | 'PRIVILEGE_ESCALATION_BLOCKED' | 'NONCE_REPLAY' | 'UNKNOWN_SENDER';
  reason: string;
  checkedAt: string;
  envelopeDigest: string;
}

const CAPABILITY_TABLE: Record<IpcMessage['sender'], ReadonlyArray<SwiCapability>> = {
  JOE: ['CAP_EVAL_POLICY', 'CAP_REQUEST_REPAIR', 'CAP_WRITE_EVIDENCE'],
  ALITA: ['CAP_READ_DISCOVERY', 'CAP_WRITE_EVIDENCE', 'CAP_EXEC_ADAPTER'],
  FIREFLY: ['CAP_NOTIFY'], // Strictly notification & routing only — zero execution or approval power
  CEK: ['CAP_READ_DISCOVERY', 'CAP_WRITE_EVIDENCE', 'CAP_EXPORT_REPORT'],
  ADVISORY_AI: [], // Zero direct microkernel capabilities; outputs are untrusted text only
  UI_CLIENT: ['CAP_READ_DISCOVERY', 'CAP_EVAL_POLICY', 'CAP_REQUEST_REPAIR', 'CAP_EXPORT_REPORT'],
  UNTRUSTED_PLUGIN: [], // Isolated; zero kernel or adapter capabilities
};

export const MICROKERNEL_INFO = {
  name: 'SWI_MICROKERNEL',
  version: '0.1.0',
  trustedCore: true,
  privilegeEscalationAllowed: false,
  untrustedModulesIsolated: true,
  modifyWindowsKernel: false,
} as const;

const seenNonces = new Set<string>();

export function resetMicrokernelNoncesForTests(): void {
  seenNonces.clear();
}

export function validateIpcMessage(
  msg: Partial<IpcMessage> | null | undefined,
  options?: { trackNonce?: boolean },
): MicrokernelDecision {
  const checkedAt = new Date().toISOString();
  const trackNonce = options?.trackNonce ?? false;

  if (!msg || typeof msg !== 'object') {
    return {
      accepted: false,
      state: 'REFUSE',
      code: 'MALFORMED_ENVELOPE',
      reason: 'IPC envelope missing or not an object. Fail-safe refusal triggered.',
      checkedAt,
      envelopeDigest: 'MALFORMED',
    };
  }

  const envelopeDigest = deterministicDigestSync(
    `${msg.messageId ?? ''}|${msg.sender ?? ''}|${msg.recipient ?? ''}|${msg.capability ?? ''}|${msg.nonce ?? ''}`,
  );

  if (
    !msg.messageId ||
    !msg.sender ||
    !msg.recipient ||
    !msg.capability ||
    !msg.nonce ||
    !msg.timestamp ||
    typeof msg.payload !== 'object' ||
    msg.payload === null
  ) {
    return {
      accepted: false,
      state: 'REFUSE',
      code: 'MALFORMED_ENVELOPE',
      reason: 'Required IPC fields missing (messageId, sender, recipient, capability, nonce, timestamp, payload).',
      checkedAt,
      envelopeDigest,
    };
  }

  if (!(msg.sender in CAPABILITY_TABLE)) {
    return {
      accepted: false,
      state: 'REFUSE',
      code: 'UNKNOWN_SENDER',
      reason: `Sender "${String(msg.sender)}" is not registered in the SWI microkernel isolation table.`,
      checkedAt,
      envelopeDigest,
    };
  }

  const allowedCaps = CAPABILITY_TABLE[msg.sender];

  // Explicit escalation guard: UI, FIREFLY, ADVISORY_AI, or untrusted modules can never claim adapter execution.
  if (msg.capability === 'CAP_EXEC_ADAPTER' && msg.sender !== 'ALITA') {
    return {
      accepted: false,
      state: 'REFUSE',
      code: 'PRIVILEGE_ESCALATION_BLOCKED',
      reason: `Sender "${msg.sender}" attempted CAP_EXEC_ADAPTER. Only ALITA via authorized SWI_KERNEL mediation may invoke Windows adapters.`,
      checkedAt,
      envelopeDigest,
    };
  }

  if (!allowedCaps.includes(msg.capability)) {
    return {
      accepted: false,
      state: 'REFUSE',
      code: 'CAPABILITY_DENIED',
      reason: `Sender "${msg.sender}" lacks capability ${msg.capability}. Isolation boundary enforced.`,
      checkedAt,
      envelopeDigest,
    };
  }

  if (trackNonce) {
    if (seenNonces.has(msg.nonce)) {
      return {
        accepted: false,
        state: 'REFUSE',
        code: 'NONCE_REPLAY',
        reason: `Replay detected: IPC nonce "${msg.nonce}" was already accepted.`,
        checkedAt,
        envelopeDigest,
      };
    }
    seenNonces.add(msg.nonce);
  }

  return {
    accepted: true,
    state: 'PASS',
    code: 'OK',
    reason: `IPC message validated: ${msg.sender} -> ${msg.recipient} (${msg.capability}).`,
    checkedAt,
    envelopeDigest,
  };
}
