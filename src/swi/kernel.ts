import { validateIpcMessage, type MicrokernelDecision } from '@/src/swi/microkernel';
import { deterministicDigestSync } from '@/src/engine/crypto';
import type { SwiGateId, SwiState } from '@/src/types/swi';

/**
 * SWI_KERNEL (v0.1.0)
 * Governance orchestration layer sitting above SWI_MICROKERNEL and strictly above Windows.
 * Evaluates formal request tuple R = (D, W, A, S, E, P, H, N, T, Q) across all 6 gates:
 *   EXECUTE(R) = ∧ G_i (i=1..6) ∧ H_confirm ∧ S_within_scope ∧ Q_recoverable
 * Never modifies, patches, or replaces the Microsoft Windows NT kernel.
 */
export interface OperationRequestTuple {
  D_deviceId: string;
  W_workflowId: string;
  A_actionId: string;
  S_scope: string;
  S_withinScope: boolean;
  E_evidenceIds: string[];
  P_policyId: string | 'POLICY_NOT_MAPPED';
  H_humanAuthorityTokenId: string | null;
  H_confirmedByHuman: boolean;
  N_nonce: string;
  T_expiresAtMs: number;
  Q_recoverable: boolean;
  runtimeId: string;
  expectedRuntimeId: string;
  replayedNonce: boolean;
}

export interface GateEvaluation {
  gate: SwiGateId;
  state: SwiState;
  detail: string;
}

export interface GovernanceDecision {
  decisionId: string;
  requestDigest: string;
  executePermitted: boolean;
  finalState: SwiState;
  microkernelDecision: MicrokernelDecision;
  gates: GateEvaluation[];
  formulaSummary: string;
  decidedAt: string;
}

export function evaluateKernelOperation(
  req: OperationRequestTuple,
  options?: { nowMs?: number; callerSender?: 'JOE' | 'ALITA' | 'UI_CLIENT' | 'FIREFLY' | 'ADVISORY_AI' },
): GovernanceDecision {
  const now = options?.nowMs ?? Date.now();
  const decidedAt = new Date(now).toISOString();
  const sender = options?.callerSender ?? 'JOE';

  const microkernelDecision = validateIpcMessage({
    messageId: `IPC-${req.N_nonce}`,
    sender,
    recipient: 'SWI_KERNEL',
    capability: sender === 'ALITA' ? 'CAP_EXEC_ADAPTER' : 'CAP_REQUEST_REPAIR',
    nonce: req.N_nonce,
    timestamp: decidedAt,
    payload: { action: req.A_actionId, device: req.D_deviceId },
  });

  const requestDigest = deterministicDigestSync(
    JSON.stringify({
      D: req.D_deviceId,
      W: req.W_workflowId,
      A: req.A_actionId,
      S: req.S_scope,
      E: [...req.E_evidenceIds].sort(),
      P: req.P_policyId,
      H: req.H_humanAuthorityTokenId,
      N: req.N_nonce,
      T: req.T_expiresAtMs,
      Q: req.Q_recoverable,
    }),
  );

  const gates: GateEvaluation[] = [
    {
      gate: 'FLOW_BIND',
      state: req.W_workflowId && req.P_policyId !== 'POLICY_NOT_MAPPED' ? 'PASS' : 'FAIL',
      detail:
        req.P_policyId === 'POLICY_NOT_MAPPED'
          ? 'Unmapped operation (POLICY_NOT_MAPPED). Cannot inherit permission from another operation.'
          : `Workflow "${req.W_workflowId}" bound to policy "${req.P_policyId}".`,
    },
    {
      gate: 'RUNTIME_MATCH',
      state: req.runtimeId && req.runtimeId === req.expectedRuntimeId ? 'PASS' : 'FAIL',
      detail:
        req.runtimeId === req.expectedRuntimeId
          ? `Verified local runtime match (${req.runtimeId}).`
          : `Runtime mismatch: got "${req.runtimeId}", expected "${req.expectedRuntimeId}".`,
    },
    {
      gate: 'HUMAN_AUTHORITY_BOUND',
      state: req.H_humanAuthorityTokenId && req.H_confirmedByHuman ? 'PASS' : 'PENDING',
      detail:
        req.H_humanAuthorityTokenId && req.H_confirmedByHuman
          ? `Human authority confirmed (${req.H_humanAuthorityTokenId}).`
          : 'Waiting for explicit human authority confirmation.',
    },
    {
      gate: 'AUTHORIZATION_VALID',
      state: req.T_expiresAtMs > now ? 'PASS' : 'FAIL',
      detail: req.T_expiresAtMs > now ? 'Authorization freshness window valid.' : 'Authorization token expired.',
    },
    {
      gate: 'E_SUFFICIENT',
      state: req.E_evidenceIds.length > 0 ? 'PASS' : 'UNKNOWN',
      detail:
        req.E_evidenceIds.length > 0
          ? `${req.E_evidenceIds.length} evidence reference(s) attached.`
          : 'Insufficient evidence — cannot assume permission.',
    },
    {
      gate: 'REPLAY_VALID',
      state: req.replayedNonce ? 'FAIL' : 'PASS',
      detail: req.replayedNonce ? `Replay detected for nonce "${req.N_nonce}".` : `Fresh nonce "${req.N_nonce}".`,
    },
  ];

  const hasFail = !microkernelDecision.accepted || gates.some((g) => g.state === 'FAIL');
  const hasUnknown = gates.some((g) => g.state === 'UNKNOWN');
  const hasPending = gates.some((g) => g.state === 'PENDING');
  const allGatesPass = microkernelDecision.accepted && gates.every((g) => g.state === 'PASS');

  const executePermitted = allGatesPass && req.H_confirmedByHuman && req.S_withinScope && req.Q_recoverable;

  let finalState: SwiState;
  if (executePermitted) finalState = 'PERMIT';
  else if (hasFail) finalState = 'REFUSE';
  else if (hasUnknown) finalState = 'UNKNOWN';
  else if (hasPending || !req.Q_recoverable || !req.S_withinScope) finalState = 'HOLD';
  else finalState = 'REFUSE';

  return {
    decisionId: `KDEC-${requestDigest.slice(0, 8).toUpperCase()}`,
    requestDigest,
    executePermitted,
    finalState,
    microkernelDecision,
    gates,
    formulaSummary: `EXECUTE(R) = ${executePermitted ? 'TRUE' : 'FALSE'} (microkernel=${microkernelDecision.accepted ? 'PASS' : 'REFUSE'}, scope=${req.S_withinScope}, recoverable=${req.Q_recoverable})`,
    decidedAt,
  };
}
